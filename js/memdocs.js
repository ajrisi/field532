// Self-Documenting Byte & Bit-Level Memory Inspector for PN532-Supported NFC Tags
// Covers: NTAG213/215/216, MIFARE Ultralight / EV1 / C, MIFARE Classic 1K/4K, ISO 14443-4 Type 4

import { NTAG_PROFILES, parseHex, fmtHex } from './constants.js';

function toBin8(b) {
  const s = (b & 0xFF).toString(2).padStart(8, '0');
  return s.slice(0, 4) + ' ' + s.slice(4);
}

function bit(b, pos) {
  return (b >> pos) & 1;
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

// Decode MIFARE Classic Sector Trailer Access Bits (bytes 6, 7, 8)
function decodeMifareAccessBits(b6, b7, b8) {
  const c1 = (b7 >> 4) & 0x0F;
  const c2 = b8 & 0x0F;
  const c3 = (b8 >> 4) & 0x0F;
  const c1n = b6 & 0x0F;
  const c2n = (b6 >> 4) & 0x0F;
  const c3n = b7 & 0x0F;
  const valid = ((c1 ^ c1n) === 0x0F) && ((c2 ^ c2n) === 0x0F) && ((c3 ^ c3n) === 0x0F);

  const dataPerm = {
    '000': 'Transport: Read/Write/Inc/Dec with Key A or B',
    '010': 'Read-only with Key A or B',
    '100': 'Read with Key A or B; Write with Key B only',
    '110': 'Value block: Read/Dec A|B; Write/Inc Key B only',
    '001': 'Value block: Read/Dec A|B; No Write/Inc',
    '011': 'Read/Write with Key B only',
    '101': 'Read with Key B only; No Write',
    '111': 'Locked: No Read/Write access',
  };
  const trailerPerm = {
    '000': 'Key A write: A | Access write: never | Key B read/write: A',
    '010': 'Key A write: never | Access write: never | Key B read: A',
    '100': 'Key A write: B | Access write: never | Key B write: B',
    '110': 'Key A/Access/Key B write: never (Locked)',
    '001': 'Transport default: Key A/Access/Key B write with Key A',
    '011': 'Key A/Access/Key B write with Key B; Access read A|B',
    '101': 'Access write: B; Key A/B never writable',
    '111': 'Access read A|B; All writes locked',
  };

  const rows = [];
  for (let blk = 0; blk < 4; blk++) {
    const code = `${(c1 >> blk) & 1}${(c2 >> blk) & 1}${(c3 >> blk) & 1}`;
    rows.push({
      bits: `C1..C3[${blk}]`,
      name: blk < 3 ? `Data Block ${blk}` : 'Sector Trailer',
      val: code,
      active: code !== '000' && code !== '001',
      meaning: blk < 3 ? (dataPerm[code] || code) : (trailerPerm[code] || code),
    });
  }
  return { valid, rows };
}

/**
 * Return rich documentation for a Type 2 (NTAG21x / Ultralight) page and optional byte index (0..3).
 */
export function describeType2Byte(tag, pageNum, byteIdx = null) {
  const chip = tag?.chip || 'NTAG215';
  const profile = NTAG_PROFILES[chip] || NTAG_PROFILES.NTAG215;
  const pageObj = (tag?.pages || []).find((p) => p.page === pageNum);
  const bytes = pageObj && !pageObj.hex.includes('--') ? parseHex(pageObj.hex) : null;
  const b = (bytes && byteIdx !== null && byteIdx < bytes.length) ? bytes[byteIdx] : null;

  // Helper to fetch another page's bytes (e.g. for BCC validation)
  const getPageBytes = (p) => {
    const po = (tag?.pages || []).find((x) => x.page === p);
    return po && !po.hex.includes('--') ? parseHex(po.hex) : null;
  };

  let pageTitle = `Page ${pageNum} (0x${pageNum.toString(16).toUpperCase().padStart(2, '0')})`;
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
        : `Manufacturer ID byte (0x04 is NXP Semiconductors).`;
    } else if (byteIdx === 1 || byteIdx === 2) {
      byteName = `UID${byteIdx} (Serial Number)`;
      byteDesc = `Factory-assigned unique serial number byte ${byteIdx} (immutable).`;
    } else if (byteIdx === 3) {
      byteName = 'BCC0 (Block Check Character 0)';
      const expected = bytes ? (0x88 ^ bytes[0] ^ bytes[1] ^ bytes[2]) : null;
      byteDesc = expected !== null
        ? `XOR checksum of 0x88 ^ UID0 ^ UID1 ^ UID2. Expected 0x${expected.toString(16).toUpperCase().padStart(2, '0')} - ${expected === b ? 'VALID OK' : 'MISMATCH FAIL'}.`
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
        ? `XOR checksum of UID3 ^ UID4 ^ UID5 ^ UID6. Expected 0x${expected.toString(16).toUpperCase().padStart(2, '0')} - ${expected === b ? 'VALID OK' : 'MISMATCH FAIL'}.`
        : 'XOR checksum of UID3..UID6.';
    } else if (byteIdx === 1) {
      byteName = 'Internal Byte';
      byteDesc = 'Factory-reserved internal silicon byte (typically 0x48 on NXP NTAG21x).';
    } else if (byteIdx === 2) {
      byteName = 'Lock0 (Static Lock Byte 0 - OTP!)';
      byteDesc = 'One-Time Programmable lock bits for pages 3–7 and block-locking bits. Setting any bit to 1 is irreversible.';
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
      byteDesc = 'One-Time Programmable lock bits for user pages 8–15. Setting any bit to 1 permanently locks that page.';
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
    pageTitle += ' - Capability Container (CC)';
    pageDesc = 'NFC Forum Type 2 Tag Capability Container (OTP OR-only). Tells phones this tag is NDEF-formatted, its capacity, and read/write permissions.';
    if (byteIdx === 0) {
      byteName = 'CC0 - NDEF Magic Number';
      byteDesc = b === 0xE1 ? '0xE1 = Valid NFC Forum Type 2 NDEF tag.' : 'Not 0xE1 - tag is unformatted or non-NDEF.';
    } else if (byteIdx === 1) {
      byteName = 'CC1 - Mapping Version';
      byteDesc = b !== null ? `NFC Forum Type 2 Mapping Version ${(b >> 4) & 0x0F}.${b & 0x0F} (0x10 = v1.0).` : 'Mapping version nibble.';
      if (b !== null) {
        bits = makeBitRows(b, [
          { hi: 7, lo: 4, name: 'Major', explain: (v) => `Major version ${v}` },
          { hi: 3, lo: 0, name: 'Minor', explain: (v) => `Minor version ${v}` },
        ]);
      }
    } else if (byteIdx === 2) {
      byteName = 'CC2 - NDEF Memory Size';
      byteDesc = b !== null ? `0x${b.toString(16).toUpperCase()} × 8 = ${b * 8} bytes of NDEF data area (0x12=NTAG213, 0x3E=NTAG215, 0x6D=NTAG216).` : 'Memory size / 8.';
    } else if (byteIdx === 3) {
      byteName = 'CC3 - Read/Write Access Conditions';
      byteDesc = 'Upper nibble = Read access (0x0 = unrestricted). Lower nibble = Write access (0x0 = unrestricted, 0xF = read-only).';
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
    pageDesc = `One-Time Programmable dynamic lock bytes covering pages 16..${profile.userEnd} (${gran} page${gran > 1 ? 's' : ''} per bit on ${chip}).`;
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
            : `Pages ${b} through ${profile.totalPages - 1} require PWD_AUTH (password protection ACTIVE).`)
        : 'First page requiring password authentication.';
    }
  } else if (pageNum === profile.cfg1Page) {
    pageTitle += ' - CFG1 (ACCESS & Counter Control)';
    pageDesc = 'Controls read/write password protection mode, config lock, NFC tap counter, and failed-password attempt limit.';
    if (byteIdx === 0) {
      byteName = 'ACCESS Byte';
      byteDesc = 'Master security & counter control register.';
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
    pageTitle += ' - PWD (32-bit Password)';
    pageDesc = '4-byte password for PWD_AUTH (0x1B). Write-only - always reads back as 00 00 00 00 for security.';
    if (byteIdx !== null) {
      byteName = `PWD${byteIdx}`;
      byteDesc = `Password byte ${byteIdx} (write-only; hardware masks reads as 0x00).`;
    }
  } else if (pageNum === profile.packPage) {
    pageTitle += ' - PACK (16-bit Password Acknowledge)';
    pageDesc = '2-byte acknowledge returned by the tag upon successful PWD_AUTH (write-only; reads back as 00 00).';
    if (byteIdx === 0 || byteIdx === 1) {
      byteName = `PACK${byteIdx}`;
      byteDesc = `Password Acknowledge byte ${byteIdx} (returned by PWD_AUTH on success).`;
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
  } else if (pageNum >= profile.userStart && pageNum <= profile.userEnd) {
    const userOffset = (pageNum - profile.userStart) * 4 + (byteIdx || 0);
    pageTitle += ` - User Memory (NDEF / Data)`;
    pageDesc = `Writable user data page (user byte offset ${(pageNum - profile.userStart) * 4}..${(pageNum - profile.userStart) * 4 + 3}).`;
    if (byteIdx !== null && b !== null) {
      const ch = (b >= 32 && b < 127) ? `'${String.fromCharCode(b)}'` : 'non-printable';
      byteName = `User Byte +${userOffset}`;
      let hint = `ASCII: ${ch}.`;
      if (userOffset === 0 && b === 0x03) hint = 'TLV Tag 0x03 = Start of NFC Forum NDEF Message TLV.';
      else if (userOffset === 1 && bytes && bytes[0] === 0x03) hint = b === 0xFF ? '3-byte TLV length marker (next 2 bytes hold 16-bit length).' : `NDEF Message TLV length = ${b} bytes.`;
      else if (b === 0xFE) hint += ' (0xFE is also the TLV Terminator marker if at end of NDEF.)';
      byteDesc = hint;
    }
  }

  return {
    title: pageTitle,
    pageDesc,
    byteName,
    byteDesc,
    hex: b !== null ? `0x${b.toString(16).toUpperCase().padStart(2, '0')}` : (pageObj ? pageObj.hex : '-'),
    bin: b !== null ? toBin8(b) : '',
    dec: b !== null ? b : null,
    bits,
  };
}

/**
 * Return rich documentation for a MIFARE Classic 1K/4K block and optional byte index (0..15).
 */
export function describeMifareClassicByte(tag, sectorNum, blockNum, byteIdx = null) {
  const sec = (tag?.sectors || []).find((s) => s.sector === sectorNum);
  const blk = sec ? (sec.blocks || []).find((x) => x.block === blockNum) : null;
  const bytes = blk ? parseHex(blk.hex) : null;
  const b = (bytes && byteIdx !== null && byteIdx < bytes.length) ? bytes[byteIdx] : null;
  const isTrailer = blk ? blk.is_trailer : (blockNum % 4 === 3);

  let title = `Sector ${sectorNum} · Block ${blockNum}`;
  let pageDesc = '';
  let byteName = byteIdx !== null ? `Byte ${byteIdx}` : 'Full Block (16 bytes)';
  let byteDesc = '';
  let bits = [];

  if (blockNum === 0) {
    title += ' - Manufacturer Block (Read-Only)';
    pageDesc = 'Factory-programmed UID, BCC checksum, SAK, ATQA, and manufacturer production data.';
    if (byteIdx !== null && byteIdx <= 3) {
      byteName = `UID${byteIdx}`;
      byteDesc = `4-byte NUID byte ${byteIdx}.`;
    } else if (byteIdx === 4) {
      byteName = 'BCC (UID Checksum)';
      const exp = bytes ? (bytes[0] ^ bytes[1] ^ bytes[2] ^ bytes[3]) : null;
      byteDesc = exp !== null ? `UID0^UID1^UID2^UID3 = 0x${exp.toString(16).toUpperCase().padStart(2, '0')} (${exp === b ? 'VALID OK' : 'MISMATCH FAIL'}).` : 'UID XOR checksum.';
    } else if (byteIdx === 5) {
      byteName = 'SAK (Select Acknowledge)';
      byteDesc = b === 0x08 ? '0x08 = MIFARE Classic 1K.' : b === 0x18 ? '0x18 = MIFARE Classic 4K.' : `SAK byte 0x${b?.toString(16).toUpperCase()}.`;
    } else if (byteIdx === 6 || byteIdx === 7) {
      byteName = `ATQA Byte ${byteIdx - 6}`;
      byteDesc = 'Answer To Request Type A (04 00 = 1K, 02 00 = 4K).';
    } else if (byteIdx !== null) {
      byteName = `Manufacturer Data[${byteIdx - 8}]`;
      byteDesc = 'Factory batch/wafer/production metadata.';
    }
  } else if (isTrailer) {
    title += ' - Sector Trailer (Keys & Access Bits)';
    pageDesc = 'Stores 6-byte Key A (bytes 0–5), 3-byte Access Bits (bytes 6–8), GPB (byte 9), and 6-byte Key B (bytes 10–15).';
    if (bytes && bytes.length === 16) {
      const decoded = decodeMifareAccessBits(bytes[6], bytes[7], bytes[8]);
      if (byteIdx === null || (byteIdx >= 6 && byteIdx <= 8)) {
        byteName = byteIdx === null ? 'Sector Trailer Access Conditions' : `Access Bits Byte ${byteIdx - 6}`;
        byteDesc = `Inverted-complement check: ${decoded.valid ? 'VALID OK' : 'CORRUPT FAIL (writing invalid access bits permanently bricks the sector!)'}`;
        bits = decoded.rows;
      } else if (byteIdx <= 5) {
        byteName = `Key A[${byteIdx}]`;
        byteDesc = '6-byte secret Key A (hardware always masks reads as 0x00).';
      } else if (byteIdx === 9) {
        byteName = 'GPB (General Purpose Byte)';
        byteDesc = 'User/MAD general purpose byte (often 0x69 on NXP factory cards or NDEF version byte).';
      } else {
        byteName = `Key B[${byteIdx - 10}]`;
        byteDesc = '6-byte Key B (readable only if Access Bits allow Key B read).';
      }
    }
  } else {
    const vb = blk && blk.value_block;
    if (vb) {
      title += ` - Value Block (Value = ${vb.value}, Backup Addr = 0x${vb.addr.toString(16).toUpperCase().padStart(2, '0')})`;
      pageDesc = 'Signed 32-bit MIFARE Classic Value Block with triple-redundant integrity encoding (value / ~value / value / addr / ~addr).';
      if (byteIdx !== null) {
        if (byteIdx <= 3) { byteName = `Value[${byteIdx}] (LE int32)`; byteDesc = `Signed 32-bit integer value = ${vb.value}.`; }
        else if (byteIdx <= 7) { byteName = `~Value[${byteIdx - 4}] (Inverted)`; byteDesc = 'Bitwise complement of Value for error detection.'; }
        else if (byteIdx <= 11) { byteName = `Value Copy[${byteIdx - 8}]`; byteDesc = 'Redundant copy of Value (must equal bytes 0-3).'; }
        else { byteName = `Backup Addr[${byteIdx - 12}]`; byteDesc = `Backup block pointer 0x${vb.addr.toString(16).toUpperCase()} (stored as A, ~A, A, ~A).`; }
      }
    } else {
      title += ' - Data Block (16 bytes)';
      pageDesc = sectorNum === 0 ? 'MAD (MIFARE Application Directory) or user data block.' : '16-byte user data / NDEF payload block.';
      if (byteIdx !== null && b !== null) {
        const ch = (b >= 32 && b < 127) ? `'${String.fromCharCode(b)}'` : 'non-printable';
        byteName = `Data Byte ${byteIdx}`;
        byteDesc = `ASCII: ${ch}.`;
      }
    }
  }

  return {
    title,
    pageDesc,
    byteName,
    byteDesc,
    hex: b !== null ? `0x${b.toString(16).toUpperCase().padStart(2, '0')}` : (blk ? blk.hex : '-'),
    bin: b !== null ? toBin8(b) : '',
    dec: b !== null ? b : null,
    bits,
  };
}
