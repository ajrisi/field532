// Memory Explorer: Byte & Bit-Level Inspector for PN532-Supported NFC Tags
// Covers: NTAG213/215/216, MIFARE Ultralight / EV1 / C, MIFARE Classic 1K/4K, ISO 14443-4 Type 4

import { NTAG_PROFILES, parseHex, fmtHex } from './constants.js';
import { decodeMifareAccessBits, parseMifareBlock0, decodeMadFunctionCluster } from './mifare_tools.js';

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

// decodeMifareAccessBits is imported from ./mifare_tools.js (single source of truth)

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
      const isAmiiboCc = bytes && bytes[0] === 0xF1 && bytes[1] === 0x10 && bytes[2] === 0xFF && bytes[3] === 0xEE;
      byteDesc = b === 0xE1
        ? '0xE1 = Valid NFC Forum Type 2 NDEF tag.'
        : (isAmiiboCc ? '0xF1 = Nintendo Amiibo signature CC (F1 10 FF EE, proprietary non-NDEF NTAG215).' : 'Not 0xE1 - tag is unformatted or non-NDEF.');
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
  } else if (profile.isI2c && pageNum === 231) {
    pageTitle += ' - PT_I2C (NTAG I2C Plus Pass-Through & I2C Lock)';
    pageDesc = 'Controls I2C interface write/read protection and pass-through authentication on NT3H2111 / NT3H2211.';
    if (byteIdx === 0) { byteName = 'PT_I2C'; byteDesc = `Pass-through / I2C access control byte (0x${(b ?? 0).toString(16).toUpperCase().padStart(2, '0')}).`; }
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
    const prop = tag?.proprietary_tag;
    if (pageNum === 240 && prop && prop.kind === 'gaming_amiibo' && prop.amiibo?.machine_id_hex) {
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
    pageDesc = 'Extended 1 KB EEPROM in Sector 1 (accessible via SECTOR_SELECT 0xC2 0x01 on NT3H2211 2K silicon).';
    if (byteIdx !== null) {
      byteName = `Sector 1 Byte +${(pageNum - 256) * 4 + byteIdx}`;
      byteDesc = 'Extended Sector 1 EEPROM byte on NTAG I2C Plus 2K.';
    }
  } else if (pageNum >= profile.userStart && pageNum <= profile.userEnd) {
    const userOffset = (pageNum - profile.userStart) * 4 + (byteIdx || 0);
    const prop = tag?.proprietary_tag;
    if (prop && prop.kind === 'gaming_amiibo') {
      if (pageNum === 4) {
        pageTitle += ' - Amiibo Flags & Write Counter';
        pageDesc = 'Nintendo Amiibo header page (internal flags and write counter bytes).';
        if (byteIdx !== null) {
          byteName = byteIdx >= 2 ? `Write Counter[${byteIdx - 2}]` : `Amiibo Header Byte ${byteIdx}`;
          byteDesc = byteIdx >= 2 ? 'Amiibo write counter / lock metadata byte.' : 'Amiibo header flag byte.';
        }
      } else if (pageNum === 21) {
        pageTitle += ' - Amiibo Plaintext Character Head (ID Bytes 0-3)';
        pageDesc = `Plaintext 4-byte Amiibo Head (${prop.amiibo?.head_hex || ''}) readable without keys: Game Series, Character ID, Variant, and Figure Type.`;
        if (byteIdx === 0) { byteName = 'Game Series MSB'; byteDesc = `Game Series 0x${(prop.amiibo?.game_series ?? 0).toString(16).toUpperCase().padStart(3, '0')}.`; }
        else if (byteIdx === 1) { byteName = 'Game Series LSB / Char Sub-ID'; byteDesc = `Character ID 0x${(prop.amiibo?.character_id ?? 0).toString(16).toUpperCase().padStart(4, '0')} (Sub-ID 0x${(prop.amiibo?.character_sub_id ?? 0).toString(16).toUpperCase()}).`; }
        else if (byteIdx === 2) { byteName = 'Character Variant'; byteDesc = `Variant code 0x${(b ?? 0).toString(16).toUpperCase().padStart(2, '0')}.`; }
        else if (byteIdx === 3) { byteName = 'Figure Type'; byteDesc = `${prop.amiibo?.figure_type_name || 'Unknown'} (0x00=Figure, 0x01=Card, 0x02=Yarn, 0x03=Band, 0x04=Wooden Block/Tsumiki).`; }
      } else if (pageNum === 22) {
        pageTitle += ' - Amiibo Plaintext Model & Series Tail (ID Bytes 4-7)';
        pageDesc = `Plaintext 4-byte Amiibo Tail (${prop.amiibo?.tail_hex || ''}) readable without keys: Model Number, Series (${prop.amiibo?.series_name || ''}), and constant 0x02.`;
        if (byteIdx === 0 || byteIdx === 1) { byteName = `Model Number[${byteIdx}] (BE uint16)`; byteDesc = `Amiibo Model #${prop.amiibo?.model_number ?? 0} (0x${(prop.amiibo?.model_number ?? 0).toString(16).toUpperCase().padStart(4, '0')}).`; }
        else if (byteIdx === 2) { byteName = 'Amiibo Series ID'; byteDesc = `${prop.amiibo?.series_name || 'Unknown'} (0x${(b ?? 0).toString(16).toUpperCase().padStart(2, '0')}).`; }
        else if (byteIdx === 3) { byteName = 'Amiibo Format Constant'; byteDesc = b === 0x02 ? '0x02 = Standard NTAG215 Amiibo v2 format.' : (b === 0x03 ? '0x03 = NTAG I2C Plus 2K Amiibo v3 format (e.g. Kirby Air Riders).' : `Unexpected constant 0x${(b ?? 0).toString(16).toUpperCase().padStart(2, '0')} (expected 0x02 or 0x03).`); }
      } else {
        pageTitle += pageNum < 21 ? ' - Amiibo Encrypted Data / HMAC Region 1' : ' - Amiibo Encrypted App Data / HMAC Region 2';
        pageDesc = 'Encrypted Nintendo Amiibo save-game / Mii / HMAC region (AES-CTR + HMAC-SHA256).';
        if (byteIdx !== null) { byteName = `Amiibo Encrypted Byte +${userOffset}`; byteDesc = 'Ciphertext / HMAC byte in Amiibo data region.'; }
      }
    } else if (prop && prop.kind === 'gaming_lego_dimensions' && pageNum >= 36 && pageNum <= 38) {
      if (pageNum === 36 || pageNum === 37) {
        pageTitle += ' - LEGO Dimensions Encrypted ID Block';
        pageDesc = '8-byte TEA-encrypted Character or Vehicle/Gadget identifier block (Pages 36-37).';
        if (byteIdx !== null) { byteName = `Encrypted ID Byte ${(pageNum - 36) * 4 + byteIdx}`; byteDesc = 'Encrypted LEGO Dimensions toy identifier byte.'; }
      } else {
        pageTitle += ' - LEGO Dimensions Toy Tag Role Marker';
        pageDesc = 'Page 38 distinguishes rewritable Vehicle/Gadget tags (00 01 00 00) from fixed Character tags (00 00 00 00).';
        if (byteIdx !== null) {
          byteName = `Role Marker Byte ${byteIdx}`;
          byteDesc = prop.lego_dimensions?.subtype === 'vehicle_gadget' ? 'Vehicle / Gadget Toy Tag marker (00 01 00 00).' : 'Character Toy Tag marker (00 00 00 00).';
        }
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
          const ch = (b >= 32 && b < 127) ? `'${String.fromCharCode(b)}'` : 'non-printable';
          byteName = `Post-0xFE Byte +${userOffset}`;
          byteDesc = `ASCII: ${ch}. Part of ${hdrTag}.`;
        }
      } else {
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
  const isTrailer = blk ? blk.is_trailer : (blockNum < 128 ? blockNum % 4 === 3 : (blockNum - 128) % 16 === 15);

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
      byteDesc = parsed0
        ? `ASCII '${b >= 32 && b < 127 ? String.fromCharCode(b) : '.'}' · ${parsed0.siliconHint} (Manuf ASCII: "${parsed0.manufAscii}").`
        : 'Factory batch/wafer/production metadata.';
    } else if (parsed0) {
      byteName = 'Manufacturer & Silicon Summary';
      byteDesc = `UID ${parsed0.uidHex} · BCC ${parsed0.bccHex} (${parsed0.bccValid ? 'VALID' : 'INVALID'}) · ${parsed0.siliconHint}`;
    }
  } else if (isTrailer) {
    title += ' - Sector Trailer (Keys & Access Bits)';
    pageDesc = 'Stores 6-byte Key A (bytes 0–5), 3-byte Access Bits (bytes 6–8), GPB (byte 9), and 6-byte Key B (bytes 10–15).';
    if (bytes && bytes.length === 16) {
      const decoded = decodeMifareAccessBits(bytes[6], bytes[7], bytes[8]);
      if (byteIdx === null || (byteIdx >= 6 && byteIdx <= 8)) {
        byteName = byteIdx === null ? 'Sector Trailer Access Conditions' : `Access Bits Byte ${byteIdx - 6}`;
        byteDesc = `${decoded.summary} · Inverted-complement check: ${decoded.valid ? 'VALID OK' : 'CORRUPT FAIL (writing invalid access bits permanently bricks the sector!)'}`;
        bits = decoded.rows;
      } else if (byteIdx <= 5) {
        byteName = `Key A[${byteIdx}]`;
        const knownA = sec?.key_a && (sec.key_type || 'A') === 'A' ? ` Unlocked using Key A: ${sec.key_a}.` : '';
        byteDesc = `6-byte secret Key A (hardware always masks reads as 0x00).${knownA}`;
      } else if (byteIdx === 9) {
        byteName = 'GPB (General Purpose Byte)';
        if (sectorNum === 0 || sectorNum === 16) {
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
          byteDesc = `User / application general purpose byte (0x${b.toString(16).toUpperCase().padStart(2, '0')}).`;
        }
      } else {
        byteName = `Key B[${byteIdx - 10}]`;
        byteDesc = decoded.keyBReadable
          ? `6-byte Key B (readable under current Access Bits${sec?.key_b ? `: ${sec.key_b}` : ''}).`
          : '6-byte Key B (hidden by current Access Bits; hardware masks reads as 0x00).';
      }
    }
  } else if (sectorNum === 0 && (blockNum === 1 || blockNum === 2) && tag?.mifare?.mad) {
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
        byteDesc = `Sector ${targetSec} AID = ${aidHex} (Cluster 0x${hi.toString(16).toUpperCase().padStart(2, '0')}: ${decodeMadFunctionCluster(hi)}; Byte0 0x${lo.toString(16).toUpperCase().padStart(2, '0')}: ${decodeMadFunctionCluster(lo)}).`;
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
      title += ` - Value Block (Value = ${vb.value}, Backup Addr = 0x${vb.addr.toString(16).toUpperCase().padStart(2, '0')})`;
      pageDesc = 'Signed 32-bit MIFARE Classic Value Block with triple-redundant integrity encoding (value / ~value / value / addr / ~addr).';
      if (byteIdx !== null) {
        if (byteIdx <= 3) { byteName = `Value[${byteIdx}] (LE int32)`; byteDesc = `Signed 32-bit integer value = ${vb.value}.`; }
        else if (byteIdx <= 7) { byteName = `~Value[${byteIdx - 4}] (Inverted)`; byteDesc = 'Bitwise complement of Value for error detection.'; }
        else if (byteIdx <= 11) { byteName = `Value Copy[${byteIdx - 8}]`; byteDesc = 'Redundant copy of Value (must equal bytes 0-3).'; }
        else { byteName = `Backup Addr[${byteIdx - 12}]`; byteDesc = `Backup block pointer 0x${vb.addr.toString(16).toUpperCase()} (stored as A, ~A, A, ~A).`; }
      }
    } else {
      const prop = tag?.proprietary_tag;
      if (prop && prop.kind === 'gaming_skylanders') {
        if (sectorNum === 0 && blockNum === 1) {
          title += ' - Skylanders Figure Header';
          pageDesc = 'Plaintext Skylanders Sector 0 Block 1: 2B Toy Type ID (LE), 8B Serial/Trading Card, 2B Variant ID (LE), and 2B CRC-16.';
          if (byteIdx !== null) {
            if (byteIdx <= 1) { byteName = `Toy Type ID[${byteIdx}] (LE uint16)`; byteDesc = `Skylanders Toy Type ID = ${prop.skylanders?.toy_type_id ?? 'N/A'}.`; }
            else if (byteIdx >= 4 && byteIdx <= 11) { byteName = `Serial / Card ID[${byteIdx - 4}]`; byteDesc = 'Figure serial / trading card identifier byte.'; }
            else if (byteIdx === 12 || byteIdx === 13) { byteName = `Variant ID[${byteIdx - 12}] (LE uint16)`; byteDesc = `Variant ID = ${prop.skylanders?.variant_hex || 'N/A'}.`; }
            else if (byteIdx >= 14) { byteName = `Header CRC-16[${byteIdx - 14}]`; byteDesc = 'CRC-16 checksum over Block 0 + Block 1.'; }
            else { byteName = `Header Byte ${byteIdx}`; byteDesc = 'Skylanders header reserved byte.'; }
          }
        } else if (sectorNum >= 1 && sectorNum <= 6) {
          title += ' - Skylanders Save Area A (Encrypted)';
          pageDesc = 'Primary alternating AES-ECB encrypted save-game area (Sectors 1-6).';
          if (byteIdx !== null) { byteName = `Area A Ciphertext Byte ${byteIdx}`; byteDesc = 'AES-ECB encrypted Skylanders save data.'; }
        } else if (sectorNum >= 8 && sectorNum <= 13) {
          title += ' - Skylanders Save Area B (Encrypted)';
          pageDesc = 'Redundant alternating AES-ECB encrypted save-game area (Sectors 8-13).';
          if (byteIdx !== null) { byteName = `Area B Ciphertext Byte ${byteIdx}`; byteDesc = 'AES-ECB encrypted Skylanders backup save data.'; }
        } else {
          title += ' - Skylanders Data Block (16 bytes)';
          pageDesc = '16-byte Skylanders metadata / sector block.';
          if (byteIdx !== null && b !== null) { byteName = `Data Byte ${byteIdx}`; byteDesc = `Hex 0x${b.toString(16).toUpperCase().padStart(2, '0')}.`; }
        }
      } else if (prop && prop.kind === 'gaming_disney_infinity') {
        title += (sectorNum === 0 && blockNum === 1) ? ' - Disney Infinity Figure Header' : ' - Disney Infinity Encrypted Save Block';
        pageDesc = (sectorNum === 0 && blockNum === 1)
          ? 'Disney Infinity MIFARE Mini (320B) figure / playset / power disc header block.'
          : 'Disney Infinity 5-sector MIFARE Mini encrypted figure save / ownership block.';
        if (byteIdx !== null && b !== null) { byteName = `Infinity Byte ${byteIdx}`; byteDesc = `Hex 0x${b.toString(16).toUpperCase().padStart(2, '0')}.`; }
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
