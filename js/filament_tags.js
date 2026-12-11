// =============================================================================
// Field532 — 3D Printer Filament Spool NFC/RFID Codec & Key Derivation Engine
// =============================================================================
// Pure-JS, air-gapped decoder, encoder, and key derivation for:
//   1. Bambu Lab RFID (MIFARE Classic 1K — HKDF-SHA256 UID key derivation + Blocks 1-16 + RSA-2048 check)
//   2. OpenSpool (NDEF application/json on NTAG215/216 / Type 4)
//   3. OpenTag3D (NDEF application/opentag3d Big-Endian binary spec v1.000)
//   4. Anycubic ACE / ACE Pro (Raw Type 2 Pages 4-31 on NTAG213/215/216 / Ultralight C)
//   5. Creality CFS (MIFARE Classic 1K Sector 1 Blocks 4-6 ASCII payload)
//   6. OpenPrintTag (NDEF application/vnd.openprinttag CBOR read support)
// =============================================================================

import { fmtHex, fmtHexCompact, parseHex, concatBytes } from './constants.js';
import { sha256Bytes, hmacSha256 } from './crypto_extra.js';

// Bambu Lab HKDF-SHA256 public salt documented by Bambu-Research-Group/RFID-Tag-Guide
export const BAMBU_HKDF_SALT = parseHex('9A 75 9C F2 C4 F7 CA FF 22 2C B9 76 9B 41 BC 96');
const BAMBU_INFO_A = new Uint8Array([0x52, 0x46, 0x49, 0x44, 0x2D, 0x41, 0x00]); // "RFID-A\0"
const BAMBU_INFO_B = new Uint8Array([0x52, 0x46, 0x49, 0x44, 0x2D, 0x42, 0x00]); // "RFID-B\0"

// Standard Creality CFS material code table (from material_database.json)
export const CREALITY_CFS_MATERIALS = {
  '100001': { material: 'PLA', detailed: 'Hyper PLA' },
  '100002': { material: 'PLA', detailed: 'CR-PLA+' },
  '100003': { material: 'PETG', detailed: 'CR-PETG' },
  '100004': { material: 'ABS', detailed: 'CR-ABS' },
  '100005': { material: 'TPU', detailed: 'CR-TPU' },
  '100006': { material: 'PLA-CF', detailed: 'Hyper PLA-CF' },
  '100007': { material: 'ASA', detailed: 'Hyper ASA' },
  '100008': { material: 'PA-CF', detailed: 'CR-PA-CF' },
  '100009': { material: 'PLA', detailed: 'CR-Silk PLA' },
  '100010': { material: 'PLA', detailed: 'Hyper PLA Matte' },
  '100011': { material: 'PETG', detailed: 'Hyper PETG' },
  '100012': { material: 'ABS', detailed: 'Hyper ABS' },
};

// Common filament material presets for Write & Clone #4 filament composers
export const FILAMENT_PRESETS = [
  {
    id: 'pla_basic', label: 'PLA Basic', material: 'PLA', detailed: 'PLA Basic', modifier: 'Basic',
    min_temp_c: 190, max_temp_c: 230, target_temp_c: 220, bed_temp_c: 55, bed_min_temp_c: 45, bed_max_temp_c: 65,
    drying_temp_c: 45, drying_time_h: 8, diameter_mm: 1.75, nozzle_diameter_mm: 0.4,
    spool_weight_g: 1000, filament_length_m: 330, density_g_cm3: 1.24, creality_code: '100001',
    bambu_material_id: 'GFA00', bambu_variant_id: 'A00-K0',
  },
  {
    id: 'pla_matte', label: 'PLA Matte', material: 'PLA', detailed: 'PLA Matte', modifier: 'Matte',
    min_temp_c: 190, max_temp_c: 230, target_temp_c: 220, bed_temp_c: 55, bed_min_temp_c: 45, bed_max_temp_c: 65,
    drying_temp_c: 45, drying_time_h: 8, diameter_mm: 1.75, nozzle_diameter_mm: 0.4,
    spool_weight_g: 1000, filament_length_m: 330, density_g_cm3: 1.31, creality_code: '100010',
    bambu_material_id: 'GFA01', bambu_variant_id: 'A01-K0',
  },
  {
    id: 'pla_silk', label: 'PLA Silk', material: 'PLA', detailed: 'PLA Silk', modifier: 'Silk',
    min_temp_c: 210, max_temp_c: 240, target_temp_c: 225, bed_temp_c: 55, bed_min_temp_c: 45, bed_max_temp_c: 65,
    drying_temp_c: 45, drying_time_h: 8, diameter_mm: 1.75, nozzle_diameter_mm: 0.4,
    spool_weight_g: 1000, filament_length_m: 330, density_g_cm3: 1.25, creality_code: '100009',
    bambu_material_id: 'GFA05', bambu_variant_id: 'A05-G0',
  },
  {
    id: 'petg_hf', label: 'PETG HF', material: 'PETG', detailed: 'PETG HF', modifier: 'HF',
    min_temp_c: 230, max_temp_c: 260, target_temp_c: 245, bed_temp_c: 70, bed_min_temp_c: 65, bed_max_temp_c: 80,
    drying_temp_c: 65, drying_time_h: 8, diameter_mm: 1.75, nozzle_diameter_mm: 0.4,
    spool_weight_g: 1000, filament_length_m: 325, density_g_cm3: 1.27, creality_code: '100011',
    bambu_material_id: 'GFG02', bambu_variant_id: 'G02-K0',
  },
  {
    id: 'abs', label: 'ABS', material: 'ABS', detailed: 'ABS', modifier: '',
    min_temp_c: 240, max_temp_c: 270, target_temp_c: 260, bed_temp_c: 90, bed_min_temp_c: 80, bed_max_temp_c: 100,
    drying_temp_c: 80, drying_time_h: 8, diameter_mm: 1.75, nozzle_diameter_mm: 0.4,
    spool_weight_g: 1000, filament_length_m: 390, density_g_cm3: 1.05, creality_code: '100004',
    bambu_material_id: 'GFB00', bambu_variant_id: 'B00-K0',
  },
  {
    id: 'asa', label: 'ASA', material: 'ASA', detailed: 'ASA', modifier: '',
    min_temp_c: 240, max_temp_c: 270, target_temp_c: 260, bed_temp_c: 95, bed_min_temp_c: 85, bed_max_temp_c: 105,
    drying_temp_c: 80, drying_time_h: 8, diameter_mm: 1.75, nozzle_diameter_mm: 0.4,
    spool_weight_g: 1000, filament_length_m: 380, density_g_cm3: 1.07, creality_code: '100007',
    bambu_material_id: 'GFB01', bambu_variant_id: 'B01-K0',
  },
  {
    id: 'tpu_95a', label: 'TPU 95A', material: 'TPU', detailed: 'TPU 95A', modifier: '95A',
    min_temp_c: 220, max_temp_c: 240, target_temp_c: 230, bed_temp_c: 45, bed_min_temp_c: 35, bed_max_temp_c: 55,
    drying_temp_c: 70, drying_time_h: 8, diameter_mm: 1.75, nozzle_diameter_mm: 0.4,
    spool_weight_g: 1000, filament_length_m: 340, density_g_cm3: 1.21, creality_code: '100005',
    bambu_material_id: 'GFU01', bambu_variant_id: 'U01-K0',
  },
  {
    id: 'pa6_cf', label: 'PA6-CF', material: 'PA6', detailed: 'PA6-CF', modifier: 'CF',
    min_temp_c: 260, max_temp_c: 290, target_temp_c: 280, bed_temp_c: 100, bed_min_temp_c: 90, bed_max_temp_c: 110,
    drying_temp_c: 85, drying_time_h: 12, diameter_mm: 1.75, nozzle_diameter_mm: 0.4,
    spool_weight_g: 1000, filament_length_m: 345, density_g_cm3: 1.18, creality_code: '100008',
    bambu_material_id: 'GFN03', bambu_variant_id: 'N03-K0',
  },
];

// =============================================================================
// LOW-LEVEL HELPERS
// =============================================================================

function readAsciiZ(bytes, offset, len) {
  let end = offset + len;
  for (let i = offset; i < offset + len && i < bytes.length; i++) {
    if (bytes[i] === 0) { end = i; break; }
  }
  const slice = bytes.slice(offset, Math.min(end, bytes.length));
  return new TextDecoder().decode(slice).trim();
}

function writeAsciiPadded(buf, offset, len, str) {
  const enc = new TextEncoder().encode(String(str || ''));
  for (let i = 0; i < len && offset + i < buf.length; i++) {
    buf[offset + i] = i < enc.length ? enc[i] : 0x00;
  }
}

function readU16LE(b, off) {
  return (b[off] | (b[off + 1] << 8)) >>> 0;
}

function writeU16LE(b, off, val) {
  const v = Math.max(0, Math.min(0xFFFF, Math.round(Number(val) || 0)));
  b[off] = v & 0xFF;
  b[off + 1] = (v >>> 8) & 0xFF;
}

function readU16BE(b, off) {
  return ((b[off] << 8) | b[off + 1]) >>> 0;
}

function writeU16BE(b, off, val) {
  const v = Math.max(0, Math.min(0xFFFF, Math.round(Number(val) || 0)));
  b[off] = (v >>> 8) & 0xFF;
  b[off + 1] = v & 0xFF;
}

function readF32LE(b, off) {
  const dv = new DataView(b.buffer, b.byteOffset + off, 4);
  return dv.getFloat32(0, true);
}

function writeF32LE(b, off, val) {
  const dv = new DataView(b.buffer, b.byteOffset + off, 4);
  dv.setFloat32(0, Number(val) || 0, true);
}

export function normalizeHexColor(hex, fallback = '#FFFFFF') {
  const clean = String(hex || '').trim().replace(/^#/, '').toUpperCase();
  if (/^[0-9A-F]{6}$/.test(clean)) return `#${clean}`;
  if (/^[0-9A-F]{8}$/.test(clean)) return `#${clean.slice(0, 6)}`;
  return fallback;
}

function hexToRgba(hex, alpha = 255) {
  const norm = normalizeHexColor(hex, '#FFFFFF').slice(1);
  return [
    parseInt(norm.slice(0, 2), 16),
    parseInt(norm.slice(2, 4), 16),
    parseInt(norm.slice(4, 6), 16),
    Math.max(0, Math.min(255, alpha)),
  ];
}

function rgbaToHex(r, g, b) {
  return '#' + [r, g, b].map((x) => (x & 0xFF).toString(16).toUpperCase().padStart(2, '0')).join('');
}

function isPrintableAscii(str) {
  return Boolean(str) && /^[\x20-\x7E]+$/.test(str);
}

function getMifareBlockMap(tag) {
  const map = new Map();
  if (!tag || !Array.isArray(tag.sectors)) return map;
  for (const s of tag.sectors) {
    if (!s || !Array.isArray(s.blocks)) continue;
    for (const b of s.blocks) {
      if (b && typeof b.block === 'number' && b.hex) {
        const bytes = parseHex(b.hex);
        if (bytes.length === 16) map.set(b.block, bytes);
      }
    }
  }
  return map;
}

function getType2PageMap(tag) {
  const map = new Map();
  if (!tag || !Array.isArray(tag.pages)) return map;
  for (const p of tag.pages) {
    if (p && typeof p.page === 'number' && p.hex) {
      const bytes = parseHex(p.hex);
      if (bytes.length === 4) map.set(p.page, bytes);
    }
  }
  return map;
}

// =============================================================================
// 1. RFC 5869 HKDF-SHA256 & BAMBU LAB KEY DERIVATION
// =============================================================================

export function hkdfSha256(ikm, salt, info, length) {
  const prk = hmacSha256(salt, ikm);
  const out = new Uint8Array(length);
  let prev = new Uint8Array(0);
  let pos = 0;
  let counter = 1;
  while (pos < length) {
    const input = concatBytes(prev, info, new Uint8Array([counter++]));
    prev = hmacSha256(prk, input);
    const take = Math.min(prev.length, length - pos);
    out.set(prev.slice(0, take), pos);
    pos += take;
  }
  return out;
}

/**
 * Derive all 16 MIFARE Classic 1K Sector Key A & Key B values for a Bambu Lab RFID tag.
 * @param {Uint8Array|string} uidInput - 4-byte tag UID (Uint8Array or hex string)
 * @returns {{ uidHex: string, keysA: string[], keysB: string[] }}
 */
export function deriveBambuKeys(uidInput) {
  const uidBytes = typeof uidInput === 'string' ? parseHex(uidInput) : new Uint8Array(uidInput || []);
  if (uidBytes.length < 4) {
    throw new Error(`Bambu Lab key derivation requires a 4-byte UID (got ${uidBytes.length}B)`);
  }
  const uid4 = uidBytes.slice(0, 4);
  const rawA = hkdfSha256(uid4, BAMBU_HKDF_SALT, BAMBU_INFO_A, 96);
  const rawB = hkdfSha256(uid4, BAMBU_HKDF_SALT, BAMBU_INFO_B, 96);
  const keysA = [];
  const keysB = [];
  for (let sec = 0; sec < 16; sec++) {
    keysA.push(fmtHexCompact(rawA.slice(sec * 6, sec * 6 + 6)));
    keysB.push(fmtHexCompact(rawB.slice(sec * 6, sec * 6 + 6)));
  }
  return { uidHex: fmtHexCompact(uid4), keysA, keysB };
}

// =============================================================================
// 1B. BAMBU LAB RFID PARSER & ENCODER (MIFARE Classic 1K)
// =============================================================================

export function parseBambuTag(tag) {
  const bm = getMifareBlockMap(tag);
  if (bm.size < 6) return null;

  const b1 = bm.get(1);
  const b2 = bm.get(2);
  const b4 = bm.get(4);
  const b5 = bm.get(5);
  const b6 = bm.get(6);
  if (!b1 || !b2 || !b4 || !b5 || !b6) return null;

  const variantId = readAsciiZ(b1, 0, 8);
  const materialId = readAsciiZ(b1, 8, 8);
  const filamentType = readAsciiZ(b2, 0, 16);
  const detailedType = readAsciiZ(b4, 0, 16);

  // Structural fingerprint: printable filament type + plausible material ID/detailed type + valid weight/diameter/temps
  const spoolWeightG = readU16LE(b5, 4);
  const diameterMm = readF32LE(b5, 8);
  const dryingTempC = readU16LE(b6, 0);
  const dryingTimeH = readU16LE(b6, 2);
  const bedTempType = readU16LE(b6, 4);
  const bedTempC = readU16LE(b6, 6);
  const minHotendTempC = readU16LE(b6, 8);
  const maxHotendTempC = readU16LE(b6, 10);

  const plausibleType = isPrintableAscii(filamentType) && filamentType.length >= 2 && filamentType.length <= 16;
  const plausibleDiam = Number.isFinite(diameterMm) && diameterMm >= 1.0 && diameterMm <= 3.5;
  const plausibleWeight = spoolWeightG >= 50 && spoolWeightG <= 5000;
  const plausibleTemps = (minHotendTempC >= 120 && minHotendTempC <= 380) || (maxHotendTempC >= 120 && maxHotendTempC <= 380);
  if (!plausibleType || (!plausibleDiam && !plausibleWeight) || !plausibleTemps) {
    return null;
  }

  const colorHex = rgbaToHex(b5[0], b5[1], b5[2]);
  const colorAlpha = b5[3];

  const b8 = bm.get(8);
  const b9 = bm.get(9);
  const b10 = bm.get(10);
  const b12 = bm.get(12);
  const b13 = bm.get(13);
  const b14 = bm.get(14);
  const b16 = bm.get(16);

  const xcamHex = b8 ? fmtHexCompact(b8.slice(0, 12)) : '';
  const nozzleRaw = b8 ? readF32LE(b8, 12) : 0;
  const nozzleDiameterMm = (Number.isFinite(nozzleRaw) && nozzleRaw > 0.05 && nozzleRaw < 3.0)
    ? Math.round(nozzleRaw * 100) / 100 : null;
  const trayUid = b9 ? readAsciiZ(b9, 0, 16) : '';
  const spoolWidthRaw = b10 ? readU16LE(b10, 4) : 0;
  const spoolWidthMm = spoolWidthRaw > 0 ? Math.round(spoolWidthRaw) / 100 : null;
  const productionDate = b12 ? readAsciiZ(b12, 0, 16) : '';
  const shortProductionDate = b13 ? readAsciiZ(b13, 0, 16) : '';
  const filamentLengthM = b14 ? readU16LE(b14, 4) : 0;

  let extraColorCount = 1;
  let secondaryColorHex = '';
  if (b16 && readU16LE(b16, 0) === 0x0002) {
    extraColorCount = readU16LE(b16, 2) || 1;
    if (extraColorCount >= 2) {
      // Block 16 bytes 4..7 store second color in ABGR order
      secondaryColorHex = rgbaToHex(b16[7], b16[6], b16[5]);
    }
  }

  // Check Sectors 10-15 (Blocks 40-62 non-trailer) for 256-byte RSA-2048 signature
  const sigChunks = [];
  let sigNonZero = 0;
  for (let sec = 10; sec <= 15; sec++) {
    for (let o = 0; o < 3; o++) {
      const blk = bm.get(sec * 4 + o);
      if (blk) {
        sigChunks.push(blk);
        for (const byte of blk) if (byte !== 0) sigNonZero++;
      }
    }
  }
  const rsaPresent = sigNonZero >= 16;
  const sigFingerprint = rsaPresent ? fmtHexCompact(sha256Bytes(concatBytes(...sigChunks))).slice(0, 16) : '';

  const diamRounded = plausibleDiam ? Math.round(diameterMm * 100) / 100 : null;
  const details = [
    ['Tag Standard', 'Bambu Lab RFID (MIFARE Classic 1K)'],
    ['Material', detailedType ? `${detailedType} (${filamentType})` : filamentType],
    ['Color', `${colorHex} (alpha ${colorAlpha})${secondaryColorHex ? ` + ${secondaryColorHex} (${extraColorCount} colors)` : ''}`],
    ['Nozzle Temperature', `${minHotendTempC} - ${maxHotendTempC} C`],
    ['Bed Temperature', bedTempC ? `${bedTempC} C (Type ${bedTempType})` : `Type ${bedTempType}`],
    ['Drying Profile', dryingTempC ? `${dryingTempC} C for ${dryingTimeH} h` : 'Not specified'],
    ['Spool Specs', `${spoolWeightG} g · ${diamRounded ? diamRounded.toFixed(2) + ' mm' : 'n/a'}${filamentLengthM ? ` · ${filamentLengthM} m` : ''}`],
  ];
  if (nozzleDiameterMm) details.push(['Recommended Nozzle', `${nozzleDiameterMm.toFixed(2)} mm`]);
  if (spoolWidthMm) details.push(['Spool Width', `${spoolWidthMm.toFixed(2)} mm`]);
  if (materialId || variantId) details.push(['Material / Variant ID', `${materialId || '-'} / ${variantId || '-'}`]);
  if (trayUid) details.push(['Tray UID', trayUid]);
  if (productionDate) details.push(['Production Date', productionDate]);
  details.push(['RSA-2048 Signature', rsaPresent ? `Present (Sectors 10-15 · SHA-256 ${sigFingerprint}...)` : 'Not present / Unsigned']);

  return {
    format: 'bambu_lab',
    format_label: 'Bambu Lab RFID',
    brand: 'Bambu Lab',
    material: filamentType,
    detailed_material: detailedType || filamentType,
    color_hex: colorHex,
    secondary_color_hex: secondaryColorHex,
    color_name: '',
    min_temp_c: minHotendTempC,
    max_temp_c: maxHotendTempC,
    bed_temp_c: bedTempC,
    bed_min_temp_c: bedTempC,
    bed_max_temp_c: bedTempC,
    drying_temp_c: dryingTempC,
    drying_time_h: dryingTimeH,
    diameter_mm: diamRounded || 1.75,
    nozzle_diameter_mm: nozzleDiameterMm || 0.4,
    spool_weight_g: spoolWeightG,
    filament_length_m: filamentLengthM,
    spool_width_mm: spoolWidthMm,
    density_g_cm3: null,
    material_id: materialId,
    variant_id: variantId,
    sku: materialId,
    serial: trayUid,
    production_date: productionDate || shortProductionDate,
    rsa_signature_present: rsaPresent,
    summary: `Bambu Lab ${detailedType || filamentType} (${colorHex}, ${spoolWeightG}g, ${minHotendTempC}-${maxHotendTempC} C)`,
    details,
    raw: { xcamHex, bedTempType, extraColorCount, shortProductionDate },
  };
}

/**
 * Encode a filament specification into a 1024-byte Bambu Lab MIFARE Classic 1K image.
 * Note: Sectors 10-15 cannot carry an authentic Bambu RSA-2048 signature without Bambu's private key.
 */
export function encodeBambuTag(spec = {}, uidInput = '04A1B2C3', { useDerivedKeys = true } = {}) {
  const uidBytes = typeof uidInput === 'string' ? parseHex(uidInput) : new Uint8Array(uidInput || [0x04, 0xA1, 0xB2, 0xC3]);
  const uid4 = uidBytes.length >= 4 ? uidBytes.slice(0, 4) : new Uint8Array([0x04, 0xA1, 0xB2, 0xC3]);
  const bcc = uid4[0] ^ uid4[1] ^ uid4[2] ^ uid4[3];
  const dump = new Uint8Array(1024);

  // Block 0: UID + BCC + SAK(08) + ATQA(04 00)
  dump.set(uid4, 0);
  dump[4] = bcc;
  dump[5] = 0x08;
  dump[6] = 0x04;
  dump[7] = 0x00;

  // Block 1: Variant ID (8B) + Material ID (8B)
  writeAsciiPadded(dump, 1 * 16, 8, spec.variant_id || 'A00-K0');
  writeAsciiPadded(dump, 1 * 16 + 8, 8, spec.material_id || spec.sku || 'GFA00');

  // Block 2: Filament Type (16B)
  writeAsciiPadded(dump, 2 * 16, 16, spec.material || 'PLA');

  // Block 4: Detailed Filament Type (16B)
  writeAsciiPadded(dump, 4 * 16, 16, spec.detailed_material || spec.material || 'PLA Basic');

  // Block 5: RGBA (4B) + Weight uint16 LE (2B) + Diameter float32 LE at offset 8
  const [r, g, b, a] = hexToRgba(spec.color_hex || '#FFFFFF', 255);
  dump[5 * 16 + 0] = r;
  dump[5 * 16 + 1] = g;
  dump[5 * 16 + 2] = b;
  dump[5 * 16 + 3] = a;
  writeU16LE(dump, 5 * 16 + 4, spec.spool_weight_g || 1000);
  writeF32LE(dump, 5 * 16 + 8, spec.diameter_mm || 1.75);

  // Block 6: Drying Temp, Drying Time, Bed Temp Type, Bed Temp, Min Hotend, Max Hotend
  writeU16LE(dump, 6 * 16 + 0, spec.drying_temp_c || 45);
  writeU16LE(dump, 6 * 16 + 2, spec.drying_time_h || 8);
  writeU16LE(dump, 6 * 16 + 4, spec.bed_temp_type || 1);
  writeU16LE(dump, 6 * 16 + 6, spec.bed_temp_c || 55);
  writeU16LE(dump, 6 * 16 + 8, spec.min_temp_c || 190);
  writeU16LE(dump, 6 * 16 + 10, spec.max_temp_c || 230);

  // Block 8: X-Cam info (12B) + Nozzle diameter float32 LE (4B)
  writeF32LE(dump, 8 * 16 + 12, spec.nozzle_diameter_mm || 0.4);

  // Block 9: Tray UID (16B)
  writeAsciiPadded(dump, 9 * 16, 16, spec.serial || fmtHexCompact(uid4) + '00000000');

  // Block 10: Spool Width in 0.01 mm at offset 4 (default 66.25 mm -> 6625)
  writeU16LE(dump, 10 * 16 + 4, Math.round((Number(spec.spool_width_mm) || 66.25) * 100));

  // Block 12: Production Date YYYY_MM_DD_HH_MM
  const now = new Date();
  const defaultDate = `${now.getUTCFullYear()}_${String(now.getUTCMonth() + 1).padStart(2, '0')}_${String(now.getUTCDate()).padStart(2, '0')}_${String(now.getUTCHours()).padStart(2, '0')}_${String(now.getUTCMinutes()).padStart(2, '0')}`;
  writeAsciiPadded(dump, 12 * 16, 16, spec.production_date || defaultDate);

  // Block 14: Filament Length in meters at offset 4
  writeU16LE(dump, 14 * 16 + 4, spec.filament_length_m || 330);

  // Block 16: Optional second color
  if (spec.secondary_color_hex) {
    const [r2, g2, b2, a2] = hexToRgba(spec.secondary_color_hex, 255);
    writeU16LE(dump, 16 * 16 + 0, 0x0002);
    writeU16LE(dump, 16 * 16 + 2, 2);
    dump[16 * 16 + 4] = a2;
    dump[16 * 16 + 5] = b2;
    dump[16 * 16 + 6] = g2;
    dump[16 * 16 + 7] = r2;
  }

  // Sector trailers (Blocks 3, 7, 11, ..., 63)
  const derived = useDerivedKeys ? deriveBambuKeys(uid4) : null;
  for (let sec = 0; sec < 16; sec++) {
    const trOff = (sec * 4 + 3) * 16;
    const keyA = derived ? parseHex(derived.keysA[sec]) : parseHex('FF FF FF FF FF FF');
    const keyB = derived ? parseHex(derived.keysB[sec]) : parseHex('FF FF FF FF FF FF');
    dump.set(keyA, trOff);
    dump.set([0xFF, 0x07, 0x80, 0x69], trOff + 6); // Transport access bits (writable)
    dump.set(keyB, trOff + 10);
  }

  return {
    bytes: dump,
    uidHex: fmtHexCompact(uid4),
    derivedKeys: derived,
    dataBlocks: [1, 2, 4, 5, 6, 8, 9, 10, 12, 14, 16].map((block) => ({
      block,
      data: dump.slice(block * 16, block * 16 + 16),
    })),
  };
}

// =============================================================================
// 2. OPENSPOOL (NDEF application/json)
// =============================================================================

export function parseOpenSpoolTag(tag) {
  if (!tag || !Array.isArray(tag.records)) return null;
  for (const rec of tag.records) {
    if (!rec || rec.kind !== 'mime') continue;
    const mt = String(rec.mime_type || rec.mime || '').toLowerCase();
    if (mt !== 'application/json') continue;
    let obj;
    try {
      const txt = rec.as_hex
        ? new TextDecoder().decode(parseHex(rec.payload || rec.data_hex || ''))
        : (rec.payload || rec.data_text || (rec.data_hex ? new TextDecoder().decode(parseHex(rec.data_hex)) : ''));
      obj = JSON.parse(txt);
    } catch { continue; }
    if (!obj || String(obj.protocol || '').toLowerCase() !== 'openspool') continue;

    const material = String(obj.type || 'PLA');
    const subtype = String(obj.subtype || '');
    const brand = String(obj.brand || 'Generic');
    const colorHex = normalizeHexColor(obj.color_hex, '#FFFFFF');
    const minTemp = Number(obj.min_temp) || 0;
    const maxTemp = Number(obj.max_temp) || 0;
    const bedMin = Number(obj.bed_min_temp) || 0;
    const bedMax = Number(obj.bed_max_temp) || 0;
    const weightG = Number(obj.spool_weight) || 0;
    const diamMm = Number(obj.diameter) || 1.75;

    const details = [
      ['Tag Standard', `OpenSpool (NDEF JSON v${obj.version || '1.0'})`],
      ['Brand', brand],
      ['Material', subtype ? `${material} (${subtype})` : material],
      ['Color', colorHex],
      ['Nozzle Temperature', (minTemp || maxTemp) ? `${minTemp} - ${maxTemp} C` : 'Not specified'],
    ];
    if (bedMin || bedMax) details.push(['Bed Temperature', `${bedMin} - ${bedMax} C`]);
    if (weightG) details.push(['Spool Weight', `${weightG} g`]);
    if (obj.diameter) details.push(['Diameter', `${diamMm} mm`]);

    return {
      format: 'openspool',
      format_label: 'OpenSpool',
      brand,
      material,
      detailed_material: subtype ? `${material} ${subtype}` : material,
      color_hex: colorHex,
      secondary_color_hex: '',
      color_name: '',
      min_temp_c: minTemp,
      max_temp_c: maxTemp,
      bed_temp_c: bedMax || bedMin || 0,
      bed_min_temp_c: bedMin,
      bed_max_temp_c: bedMax,
      drying_temp_c: 0,
      drying_time_h: 0,
      diameter_mm: diamMm,
      nozzle_diameter_mm: 0.4,
      spool_weight_g: weightG || 1000,
      filament_length_m: 0,
      spool_width_mm: null,
      density_g_cm3: null,
      material_id: '',
      variant_id: '',
      sku: '',
      serial: '',
      production_date: '',
      rsa_signature_present: false,
      summary: `OpenSpool ${brand} ${material} (${colorHex}${minTemp || maxTemp ? `, ${minTemp}-${maxTemp} C` : ''})`,
      details,
      raw: obj,
    };
  }
  return null;
}

export function encodeOpenSpoolNdefRecord(spec = {}) {
  const payload = {
    protocol: 'openspool',
    version: '1.0',
    type: String(spec.material || 'PLA'),
    color_hex: normalizeHexColor(spec.color_hex, '#FFFFFF').slice(1),
    brand: String(spec.brand || 'Generic'),
    min_temp: String(Math.round(Number(spec.min_temp_c) || 190)),
    max_temp: String(Math.round(Number(spec.max_temp_c) || 230)),
  };
  if (spec.detailed_material && spec.detailed_material !== spec.material) {
    payload.subtype = String(spec.detailed_material);
  }
  if (spec.bed_min_temp_c || spec.bed_temp_c) {
    payload.bed_min_temp = String(Math.round(Number(spec.bed_min_temp_c || spec.bed_temp_c)));
  }
  if (spec.bed_max_temp_c || spec.bed_temp_c) {
    payload.bed_max_temp = String(Math.round(Number(spec.bed_max_temp_c || spec.bed_temp_c)));
  }
  if (spec.spool_weight_g) {
    payload.spool_weight = String(Math.round(Number(spec.spool_weight_g)));
  }
  const text = JSON.stringify(payload);
  return {
    kind: 'mime',
    mime_type: 'application/json',
    payload: text,
    as_hex: false,
  };
}

// =============================================================================
// 3. OPENTAG3D (NDEF application/opentag3d — opentag3d.info/spec.html)
// =============================================================================

export function parseOpenTag3DTag(tag) {
  if (!tag || !Array.isArray(tag.records)) return null;
  for (const rec of tag.records) {
    if (!rec || rec.kind !== 'mime') continue;
    const mt = String(rec.mime_type || rec.mime || '').toLowerCase();
    if (mt !== 'application/opentag3d') continue;
    const raw = rec.as_hex
      ? parseHex(rec.payload || rec.data_hex || '')
      : (rec.data_hex ? parseHex(rec.data_hex) : new TextEncoder().encode(rec.payload || rec.data_text || ''));
    if (raw.length < 0x95) continue;

    const versionInt = readU16BE(raw, 0x00);
    const versionStr = (versionInt / 1000).toFixed(3);
    const baseMaterial = readAsciiZ(raw, 0x02, 5);
    const modifiers = readAsciiZ(raw, 0x07, 5);
    const brand = readAsciiZ(raw, 0x0C, 16);
    const colorName = readAsciiZ(raw, 0x1C, 32);
    const color1 = rgbaToHex(raw[0x3C], raw[0x3D], raw[0x3E]);
    const color2 = raw[0x43] > 0 ? rgbaToHex(raw[0x40], raw[0x41], raw[0x42]) : '';
    const serial = readAsciiZ(raw, 0x4C, 32);
    const sku = readAsciiZ(raw, 0x6C, 16);

    const mYear = readU16BE(raw, 0x84);
    const mMonth = raw[0x86];
    const mDay = raw[0x87];
    const prodDate = mYear >= 2000 ? `${mYear}-${String(mMonth).padStart(2, '0')}-${String(mDay).padStart(2, '0')}` : '';

    const diamUm = readU16BE(raw, 0x8C);
    const diameterMm = diamUm ? Math.round(diamUm) / 1000 : 1.75;
    const toleranceMm = raw[0x8E] ? (raw[0x8E] / 100) : null;
    const minNozzleMm = raw[0x8F] ? (raw[0x8F] / 10) : null;

    const targetPrintC = raw[0x90] * 5;
    const minPrintC = raw[0x91] * 5;
    const maxPrintC = raw[0x92] * 5;
    const chamberC = raw[0x93] * 5;
    const targetBedC = raw[0x94] * 5;
    const minBedC = raw.length > 0x95 ? raw[0x95] * 5 : 0;
    const maxBedC = raw.length > 0x96 ? raw[0x96] * 5 : 0;
    const maxDryC = raw.length > 0x9A ? raw[0x9A] * 5 : 0;
    const dryTimeH = raw.length > 0x9B ? raw[0x9B] : 0;
    const density = raw.length >= 0x9E ? readU16BE(raw, 0x9C) / 1000 : null;
    const targetWeightG = raw.length >= 0xA0 ? readU16BE(raw, 0x9E) : 0;
    const emptySpoolG = raw.length >= 0xA2 ? readU16BE(raw, 0xA0) : 0;
    const measuredLenM = raw.length >= 0xA4 ? readU16BE(raw, 0xA2) : 0;
    const measuredWeightG = raw.length >= 0xA6 ? readU16BE(raw, 0xA4) : 0;

    const detailed = modifiers ? `${baseMaterial} ${modifiers}` : baseMaterial;
    const details = [
      ['Tag Standard', `OpenTag3D (v${versionStr}, ${raw.length}B NDEF binary)`],
      ['Brand', brand || 'Generic'],
      ['Material', detailed || 'Unknown'],
      ['Color', `${colorName ? colorName + ' ' : ''}${color1}${color2 ? ` + ${color2}` : ''}`],
      ['Nozzle Temperature', `${minPrintC || targetPrintC} - ${maxPrintC || targetPrintC} C (target ${targetPrintC} C)`],
      ['Bed Temperature', `${targetBedC} C${minBedC || maxBedC ? ` (${minBedC}-${maxBedC} C)` : ''}`],
    ];
    if (chamberC) details.push(['Chamber Temperature', `${chamberC} C`]);
    if (maxDryC) details.push(['Drying Profile', `${maxDryC} C for ${dryTimeH} h`]);
    details.push(['Spool Specs', `${targetWeightG || measuredWeightG || 0} g · ${diameterMm.toFixed(2)} mm${density ? ` · ${density.toFixed(2)} g/cm3` : ''}${measuredLenM ? ` · ${measuredLenM} m` : ''}`]);
    if (minNozzleMm) details.push(['Min Nozzle', `${minNozzleMm.toFixed(1)} mm`]);
    if (toleranceMm) details.push(['Diameter Tolerance', `+/- ${toleranceMm.toFixed(2)} mm`]);
    if (emptySpoolG) details.push(['Empty Spool Weight', `${emptySpoolG} g`]);
    if (sku) details.push(['SKU', sku]);
    if (serial) details.push(['Serial / Batch', serial]);
    if (prodDate) details.push(['Manufacture Date', prodDate]);

    return {
      format: 'opentag3d',
      format_label: 'OpenTag3D',
      brand: brand || 'Generic',
      material: baseMaterial || 'PLA',
      detailed_material: detailed || 'PLA',
      color_hex: color1,
      secondary_color_hex: color2,
      color_name: colorName,
      min_temp_c: minPrintC || targetPrintC,
      max_temp_c: maxPrintC || targetPrintC,
      bed_temp_c: targetBedC,
      bed_min_temp_c: minBedC || targetBedC,
      bed_max_temp_c: maxBedC || targetBedC,
      drying_temp_c: maxDryC,
      drying_time_h: dryTimeH,
      diameter_mm: diameterMm,
      nozzle_diameter_mm: minNozzleMm || 0.4,
      spool_weight_g: targetWeightG || measuredWeightG || 1000,
      filament_length_m: measuredLenM,
      spool_width_mm: null,
      density_g_cm3: density,
      material_id: '',
      variant_id: '',
      sku,
      serial,
      production_date: prodDate,
      rsa_signature_present: false,
      summary: `OpenTag3D ${brand || 'Generic'} ${detailed} (${colorName || color1}, ${targetWeightG || 1000}g, ${targetPrintC} C)`,
      details,
      raw: { versionStr, targetPrintC, chamberC, emptySpoolG },
    };
  }
  return null;
}

export function encodeOpenTag3DNdefRecord(spec = {}) {
  const buf = new Uint8Array(0xA6); // 166 bytes covers full v1.000 operational + inventory layout
  writeU16BE(buf, 0x00, 1000); // v1.000
  writeAsciiPadded(buf, 0x02, 5, spec.material || 'PLA');
  const mod = spec.modifier || (spec.detailed_material && spec.detailed_material !== spec.material
    ? String(spec.detailed_material).replace(new RegExp(`^${spec.material || ''}\\s*`, 'i'), '') : '');
  writeAsciiPadded(buf, 0x07, 5, mod);
  writeAsciiPadded(buf, 0x0C, 16, spec.brand || 'Generic');
  writeAsciiPadded(buf, 0x1C, 32, spec.color_name || '');

  const c1 = hexToRgba(spec.color_hex || '#FFFFFF', 255);
  buf.set(c1, 0x3C);
  if (spec.secondary_color_hex) {
    buf.set(hexToRgba(spec.secondary_color_hex, 255), 0x40);
  }
  writeAsciiPadded(buf, 0x4C, 32, spec.serial || '');
  writeAsciiPadded(buf, 0x6C, 16, spec.sku || '');

  const now = new Date();
  writeU16BE(buf, 0x84, now.getUTCFullYear());
  buf[0x86] = now.getUTCMonth() + 1;
  buf[0x87] = now.getUTCDate();
  buf[0x88] = now.getUTCHours();
  buf[0x89] = now.getUTCMinutes();
  buf[0x8A] = now.getUTCSeconds();

  writeU16BE(buf, 0x8C, Math.round((Number(spec.diameter_mm) || 1.75) * 1000));
  buf[0x8E] = 2; // +/- 0.02 mm
  buf[0x8F] = Math.round((Number(spec.nozzle_diameter_mm) || 0.4) * 10);

  const minP = Number(spec.min_temp_c) || 190;
  const maxP = Number(spec.max_temp_c) || 230;
  const targetP = Number(spec.target_temp_c) || Math.round((minP + maxP) / 2);
  buf[0x90] = Math.round(targetP / 5);
  buf[0x91] = Math.round(minP / 5);
  buf[0x92] = Math.round(maxP / 5);
  buf[0x93] = Math.round((Number(spec.chamber_temp_c) || 0) / 5);

  const bedT = Number(spec.bed_temp_c) || 60;
  buf[0x94] = Math.round(bedT / 5);
  buf[0x95] = Math.round((Number(spec.bed_min_temp_c) || bedT) / 5);
  buf[0x96] = Math.round((Number(spec.bed_max_temp_c) || bedT) / 5);

  buf[0x9A] = Math.round((Number(spec.drying_temp_c) || 45) / 5);
  buf[0x9B] = Math.round(Number(spec.drying_time_h) || 8);
  writeU16BE(buf, 0x9C, Math.round((Number(spec.density_g_cm3) || 1.24) * 1000));
  writeU16BE(buf, 0x9E, Math.round(Number(spec.spool_weight_g) || 1000));
  writeU16BE(buf, 0xA0, Math.round(Number(spec.empty_spool_weight_g) || 200));
  writeU16BE(buf, 0xA2, Math.round(Number(spec.filament_length_m) || 330));
  writeU16BE(buf, 0xA4, Math.round(Number(spec.spool_weight_g) || 1000));

  return {
    kind: 'mime',
    mime_type: 'application/opentag3d',
    payload: fmtHex(buf),
    as_hex: true,
  };
}

// =============================================================================
// 4. ANYCUBIC ACE / ACE PRO (Type 2 Raw Pages 4-31)
// =============================================================================

export function parseAnycubicAceTag(tag) {
  const pm = getType2PageMap(tag);
  const p4 = pm.get(4);
  if (!p4) return null;
  // ACE Pro magic header on Page 4: 0x7B 0x00 0x65 0x00 (v2) or 0x7B 0x00 ...
  if (p4[0] !== 0x7B || p4[1] !== 0x00) return null;

  const readPages = (start, count) => {
    const out = new Uint8Array(count * 4);
    for (let i = 0; i < count; i++) {
      const pg = pm.get(start + i);
      if (pg) out.set(pg, i * 4);
    }
    return out;
  };

  const version = p4[2];
  const sku = readAsciiZ(readPages(5, 5), 0, 20);
  const brand = readAsciiZ(readPages(10, 5), 0, 20);
  const material = readAsciiZ(readPages(15, 5), 0, 20);
  const p20 = pm.get(20) || new Uint8Array(4);
  // Page 20: ABGR ([alpha, blue, green, red])
  const colorHex = rgbaToHex(p20[3], p20[2], p20[1]);
  const p24 = pm.get(24) || new Uint8Array(4);
  const minTempC = readU16LE(p24, 0);
  const maxTempC = readU16LE(p24, 2);
  const p29 = pm.get(29) || new Uint8Array(4);
  const bedMinC = readU16LE(p29, 0);
  const bedMaxC = readU16LE(p29, 2);
  const p30 = pm.get(30) || new Uint8Array(4);
  const diamRaw = readU16LE(p30, 0);
  const diameterMm = diamRaw ? diamRaw / 100 : 1.75;
  const lengthM = readU16LE(p30, 2);
  const p31 = pm.get(31) || new Uint8Array(4);
  const weightG = readU16LE(p31, 0);

  const details = [
    ['Tag Standard', `Anycubic ACE Pro (Type 2 Pages 4-31, v0x${version.toString(16).toUpperCase()})`],
    ['Brand', brand || 'Anycubic'],
    ['Material', material || 'PLA'],
    ['SKU', sku || '-'],
    ['Color', colorHex],
    ['Nozzle Temperature', `${minTempC} - ${maxTempC} C`],
    ['Bed Temperature', `${bedMinC} - ${bedMaxC} C`],
    ['Spool Specs', `${weightG || 1000} g · ${diameterMm.toFixed(2)} mm${lengthM ? ` · ${lengthM} m` : ''}`],
  ];

  return {
    format: 'anycubic_ace',
    format_label: 'Anycubic ACE Pro',
    brand: brand || 'Anycubic',
    material: material || 'PLA',
    detailed_material: material || 'PLA',
    color_hex: colorHex,
    secondary_color_hex: '',
    color_name: '',
    min_temp_c: minTempC,
    max_temp_c: maxTempC,
    bed_temp_c: bedMaxC || bedMinC,
    bed_min_temp_c: bedMinC,
    bed_max_temp_c: bedMaxC,
    drying_temp_c: 0,
    drying_time_h: 0,
    diameter_mm: diameterMm,
    nozzle_diameter_mm: 0.4,
    spool_weight_g: weightG || 1000,
    filament_length_m: lengthM,
    spool_width_mm: null,
    density_g_cm3: null,
    material_id: '',
    variant_id: '',
    sku,
    serial: '',
    production_date: '',
    rsa_signature_present: false,
    summary: `Anycubic ACE ${brand || 'AC'} ${material || 'PLA'} (${colorHex}, ${minTempC}-${maxTempC} C, ${weightG || 1000}g)`,
    details,
    raw: { version },
  };
}

/**
 * Encode a filament spec into Anycubic ACE Pro Type 2 pages (Pages 4-31) + 540B NTAG215 binary dump.
 */
export function encodeAnycubicAcePages(spec = {}) {
  const ntag = new Uint8Array(540);
  // Minimal valid NTAG215 header for .bin export (UID 04 41 43 45 00 00 01)
  const uid = [0x04, 0x41, 0x43, 0x45, 0x00, 0x00, 0x01];
  ntag[0] = uid[0]; ntag[1] = uid[1]; ntag[2] = uid[2]; ntag[3] = 0x88 ^ uid[0] ^ uid[1] ^ uid[2];
  ntag[4] = uid[3]; ntag[5] = uid[4]; ntag[6] = uid[5]; ntag[7] = uid[6];
  ntag[8] = uid[3] ^ uid[4] ^ uid[5] ^ uid[6];
  ntag.set([0xE1, 0x10, 0x3E, 0x00], 12);

  // Page 4: Magic + v2 marker
  ntag.set([0x7B, 0x00, 0x65, 0x00], 4 * 4);
  // Pages 5-9: SKU (20B)
  const defaultSku = `AH${String(spec.material || 'PLA').toUpperCase().slice(0, 4)}-101`;
  writeAsciiPadded(ntag, 5 * 4, 20, spec.sku || defaultSku);
  // Pages 10-14: Brand (20B)
  writeAsciiPadded(ntag, 10 * 4, 20, spec.brand || 'AC');
  // Pages 15-19: Material (20B)
  writeAsciiPadded(ntag, 15 * 4, 20, spec.material || 'PLA');
  // Page 20: Color ABGR
  const [r, g, b, a] = hexToRgba(spec.color_hex || '#FFFFFF', 255);
  ntag.set([a, b, g, r], 20 * 4);
  // Page 24: Extruder min/max temp (uint16 LE)
  writeU16LE(ntag, 24 * 4 + 0, spec.min_temp_c || 190);
  writeU16LE(ntag, 24 * 4 + 2, spec.max_temp_c || 230);
  // Page 29: Bed min/max temp (uint16 LE)
  writeU16LE(ntag, 29 * 4 + 0, spec.bed_min_temp_c || spec.bed_temp_c || 55);
  writeU16LE(ntag, 29 * 4 + 2, spec.bed_max_temp_c || spec.bed_temp_c || 65);
  // Page 30: Diameter (0.01 mm uint16 LE) + Length (m uint16 LE)
  writeU16LE(ntag, 30 * 4 + 0, Math.round((Number(spec.diameter_mm) || 1.75) * 100));
  writeU16LE(ntag, 30 * 4 + 2, Math.round(Number(spec.filament_length_m) || 330));
  // Page 31: Weight (g uint16 LE)
  writeU16LE(ntag, 31 * 4 + 0, Math.round(Number(spec.spool_weight_g) || 1000));

  const pages = [];
  for (let p = 4; p <= 31; p++) {
    pages.push({ page: p, data: ntag.slice(p * 4, p * 4 + 4) });
  }
  return { pages, bytes: ntag };
}

// =============================================================================
// 5. CREALITY CFS (MIFARE Classic 1K Sector 1 Blocks 4-6)
// =============================================================================

export function parseCrealityCfsTag(tag) {
  const bm = getMifareBlockMap(tag);
  const b4 = bm.get(4);
  const b5 = bm.get(5);
  const b6 = bm.get(6);
  if (!b4 || !b5 || !b6) return null;

  const combined = concatBytes(b4, b5, b6);
  const ascii = readAsciiZ(combined, 0, 48);
  // Signature: 48-char ASCII string with '#' + 6 hex digits at offset 17..23
  if (ascii.length < 34 || ascii[17] !== '#') return null;
  const colorPart = ascii.slice(17, 24).toUpperCase();
  if (!/^#[0-9A-F]{6}$/.test(colorPart)) return null;

  const batch = ascii.slice(0, 3);
  const dateCode = ascii.slice(3, 8);
  const supplier = ascii.slice(8, 11);
  const matCode = ascii.slice(11, 17);
  const lengthM = parseInt(ascii.slice(24, 28), 10) || 0;
  const serial = ascii.slice(28, 34);
  const matInfo = CREALITY_CFS_MATERIALS[matCode] || { material: `Code ${matCode}`, detailed: `Creality Material ${matCode}` };
  const estWeightG = lengthM >= 300 ? 1000 : (lengthM >= 150 ? 500 : (lengthM > 0 ? Math.round(lengthM * 3) : 1000));

  const details = [
    ['Tag Standard', 'Creality CFS (MIFARE Classic 1K Sector 1)'],
    ['Material', `${matInfo.detailed} (Code ${matCode})`],
    ['Color', colorPart],
    ['Filament Length', `${lengthM} m (~${estWeightG} g)`],
    ['Batch / Supplier', `${batch} / ${supplier}`],
    ['Date Code (YYMDD)', dateCode],
    ['Serial Number', serial],
  ];

  return {
    format: 'creality_cfs',
    format_label: 'Creality CFS',
    brand: 'Creality',
    material: matInfo.material,
    detailed_material: matInfo.detailed,
    color_hex: colorPart,
    secondary_color_hex: '',
    color_name: '',
    min_temp_c: 0,
    max_temp_c: 0,
    bed_temp_c: 0,
    bed_min_temp_c: 0,
    bed_max_temp_c: 0,
    drying_temp_c: 0,
    drying_time_h: 0,
    diameter_mm: 1.75,
    nozzle_diameter_mm: 0.4,
    spool_weight_g: estWeightG,
    filament_length_m: lengthM,
    spool_width_mm: null,
    density_g_cm3: null,
    material_id: matCode,
    variant_id: '',
    sku: matCode,
    serial,
    production_date: dateCode,
    rsa_signature_present: false,
    summary: `Creality CFS ${matInfo.detailed} (${colorPart}, ${lengthM} m, Code ${matCode})`,
    details,
    raw: { batch, dateCode, supplier, matCode, ascii },
  };
}

export function encodeCrealityCfsBlocks(spec = {}) {
  const batch = String(spec.batch || '56D').toUpperCase().padEnd(3, '0').slice(0, 3);
  const now = new Date();
  const yy = String(now.getUTCFullYear()).slice(-2);
  const mChar = (now.getUTCMonth() + 1).toString(16).toUpperCase();
  const dd = String(now.getUTCDate()).padStart(2, '0');
  const dateCode = String(spec.date_code || `${yy}${mChar}${dd}`).padEnd(5, '0').slice(0, 5);
  const supplier = String(spec.supplier || '0A2').toUpperCase().padEnd(3, '0').slice(0, 3);

  let matCode = String(spec.creality_code || spec.material_id || '');
  if (!/^\d{6}$/.test(matCode)) {
    const preset = FILAMENT_PRESETS.find((p) => p.material.toUpperCase() === String(spec.material || 'PLA').toUpperCase());
    matCode = preset ? preset.creality_code : '100001';
  }
  const color = normalizeHexColor(spec.color_hex, '#FFFFFF');
  const lenM = String(Math.max(1, Math.min(9999, Math.round(Number(spec.filament_length_m) || 330)))).padStart(4, '0');
  const serial = String(spec.serial || '000001').replace(/[^0-9A-Za-z]/g, '').padStart(6, '0').slice(0, 6);
  const ascii = `${batch}${dateCode}${supplier}${matCode}${color}${lenM}${serial}00000000000000`.slice(0, 48);
  const payload = new TextEncoder().encode(ascii);

  const dump = new Uint8Array(1024);
  dump.set([0x04, 0xCF, 0x51, 0x01, 0x04 ^ 0xCF ^ 0x51 ^ 0x01, 0x08, 0x04, 0x00], 0);
  dump.set(payload.slice(0, 16), 4 * 16);
  dump.set(payload.slice(16, 32), 5 * 16);
  dump.set(payload.slice(32, 48), 6 * 16);
  for (let sec = 0; sec < 16; sec++) {
    const tr = (sec * 4 + 3) * 16;
    dump.set([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0x80, 0x69, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], tr);
  }

  return {
    ascii,
    bytes: dump,
    blocks: [
      { block: 4, data: dump.slice(4 * 16, 5 * 16) },
      { block: 5, data: dump.slice(5 * 16, 6 * 16) },
      { block: 6, data: dump.slice(6 * 16, 7 * 16) },
    ],
  };
}

// =============================================================================
// 6. OPENPRINTTAG (NDEF application/vnd.openprinttag — Read Detection)
// =============================================================================

export function parseOpenPrintTag(tag) {
  if (!tag || !Array.isArray(tag.records)) return null;
  for (const rec of tag.records) {
    if (!rec || rec.kind !== 'mime') continue;
    const mt = String(rec.mime_type || rec.mime || '').toLowerCase();
    if (mt !== 'application/vnd.openprinttag') continue;
    const raw = rec.as_hex
      ? parseHex(rec.payload || rec.data_hex || '')
      : (rec.data_hex ? parseHex(rec.data_hex) : new TextEncoder().encode(rec.payload || rec.data_text || ''));
    // Extract readable UTF-8 strings from CBOR payload for instant human inspection
    const asciiRuns = (new TextDecoder('utf-8', { fatal: false }).decode(raw).match(/[A-Za-z0-9][A-Za-z0-9 ._\-+#]{2,40}/g) || []).slice(0, 8);
    return {
      format: 'openprinttag',
      format_label: 'OpenPrintTag',
      brand: asciiRuns[0] || 'OpenPrintTag',
      material: asciiRuns[1] || 'Filament / Resin',
      detailed_material: asciiRuns.slice(0, 2).join(' · ') || 'OpenPrintTag CBOR',
      color_hex: '#888888',
      secondary_color_hex: '',
      color_name: '',
      min_temp_c: 0,
      max_temp_c: 0,
      bed_temp_c: 0,
      bed_min_temp_c: 0,
      bed_max_temp_c: 0,
      drying_temp_c: 0,
      drying_time_h: 0,
      diameter_mm: 1.75,
      nozzle_diameter_mm: 0.4,
      spool_weight_g: 0,
      filament_length_m: 0,
      spool_width_mm: null,
      density_g_cm3: null,
      material_id: '',
      variant_id: '',
      sku: '',
      serial: '',
      production_date: '',
      rsa_signature_present: false,
      summary: `OpenPrintTag CBOR payload (${raw.length}B)${asciiRuns.length ? ' · ' + asciiRuns.slice(0, 3).join(', ') : ''}`,
      details: [
        ['Tag Standard', 'OpenPrintTag (NDEF application/vnd.openprinttag CBOR)'],
        ['Payload Size', `${raw.length} bytes`],
        ['Extracted Strings', asciiRuns.length ? asciiRuns.join(' · ') : '(binary CBOR fields)'],
      ],
      raw: { byteLength: raw.length, asciiRuns },
    };
  }
  return null;
}

// =============================================================================
// UNIFIED AUTO-DETECTION ENTRY POINT
// =============================================================================

export function detectFilamentTag(tag) {
  if (!tag) return null;
  return (
    parseOpenSpoolTag(tag) ||
    parseOpenTag3DTag(tag) ||
    parseOpenPrintTag(tag) ||
    parseAnycubicAceTag(tag) ||
    parseBambuTag(tag) ||
    parseCrealityCfsTag(tag) ||
    null
  );
}
