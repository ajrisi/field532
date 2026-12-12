// Raw InCommunicateThru & Non-ISO-DEP Layer-2/3 RF Drivers (PN532 CIU Register Control)
// Supports Live Read, Write, Cloning, Binary Codec & Hardware Simulation for:
//  1. STMicroelectronics ST25TB / SRx (SRI512/ST25TB512, SRT512, SRIX512, SRI2K/ST25TB02K, SRI4K, SRIX4K/ST25TB04K)
//  2. STMicroelectronics SR176 (176-bit / 16 x 2B ISO 14443-2B tag)
//  3. ASK CTS256B / CTS512B (C-Ticket ISO 14443-2B paper transit ticket)
//  4. HID PicoPass / iCLASS in ISO 14443B-2 106 kbps BPSK mode (2KS / 16KS / 32KS)
//  5. Atmel / Microchip CryptoRF (AT88RF04C ISO 14443-2B multi-zone memory card)
//  6. Innovatron ISO 14443-B' (B-Prime Legacy Calypso CD97 / GTML / CTS)
//  7. Kovio / Thinfilm NFC Barcode (128-bit / 16B & 256-bit / 32B Type-A anticollision-less bitstream)
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, fmtHexCompact, parseHex, concatBytes, equalBytes, sleep } from './constants.js';
import { PN532Error } from './pn532.js';
import { CIU_TX_MODE, CIU_RX_MODE, CIU_BIT_FRAMING } from './ciuhacks.js';
import { unwrapNdefTlv, wrapNdefTlv, decodeRecords, encodeRecords } from './ndef.js';

export const CIU_TX_AUTO = 0x6305;

const _thruTextDec = new TextDecoder('utf-8', { fatal: false });

function _thruToAscii(bytes) {
  return Array.from(bytes, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('');
}

// ============================================================================
// CRC-16 Helpers (ISO 14443-A, ISO 14443-B, Kovio NFC Barcode CCITT)
// ============================================================================

export function computeIso14443ACrc16(bytes) {
  let crc = 0x6363;
  for (let i = 0; i < bytes.length; i++) {
    let ch = bytes[i] ^ (crc & 0xFF);
    ch = (ch ^ (ch << 4)) & 0xFF;
    crc = ((crc >>> 8) ^ (ch << 8) ^ (ch << 3) ^ (ch >>> 4)) & 0xFFFF;
  }
  return new Uint8Array([crc & 0xFF, (crc >>> 8) & 0xFF]);
}

export function computeIso14443BCrc16(bytes) {
  let crc = 0xFFFF;
  for (let i = 0; i < bytes.length; i++) {
    let ch = bytes[i] ^ (crc & 0xFF);
    ch = (ch ^ (ch << 4)) & 0xFF;
    crc = ((crc >>> 8) ^ (ch << 8) ^ (ch << 3) ^ (ch >>> 4)) & 0xFFFF;
  }
  crc = (~crc) & 0xFFFF;
  return new Uint8Array([crc & 0xFF, (crc >>> 8) & 0xFF]);
}

export function computeKovioCrc16(bytes) {
  // NFC Forum Type NFC Barcode (Kovio) uses 16-bit CRC-CCITT (poly 0x1021, init 0xFFFF, MSB-first)
  let crc = 0xFFFF;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= (bytes[i] << 8);
    for (let b = 0; b < 8; b++) {
      crc = (crc & 0x8000) ? (((crc << 1) ^ 0x1021) & 0xFFFF) : ((crc << 1) & 0xFFFF);
    }
  }
  return new Uint8Array([(crc >>> 8) & 0xFF, crc & 0xFF]);
}

// ============================================================================
// PN532 CIU Register Framing Wrappers for Raw InCommunicateThru
// ============================================================================

/**
 * Configure the PN532 Contactless Interface Unit (CIU) for raw ISO 14443-2B
 * (106 kbps, 10% ASK NRZ TX, 847.5 kHz BPSK RX, Type-B framing bits 1:0 = 11b),
 * execute `fn()`, and restore original CIU registers in `finally`.
 */
export async function withPn532TypeBThru(drv, fn, { txCrc = true, rxCrc = true, primeAnalog = true } = {}) {
  await drv.setRfField(true);
  if (primeAnalog && typeof drv.inListPassiveTarget === 'function') {
    // Brief standard BrTy=0x03 poll loads PN532 firmware's Type-B 10% ASK conductance & BPSK demodulator registers
    await drv.inListPassiveTarget(1, 0x03, new Uint8Array([0x00]), 80).catch(() => {});
  }
  const saved = await drv.readRegister([CIU_TX_MODE, CIU_RX_MODE, CIU_BIT_FRAMING]);
  const origTx = saved[CIU_TX_MODE] ?? 0x80;
  const origRx = saved[CIU_RX_MODE] ?? 0x80;
  const origBf = saved[CIU_BIT_FRAMING] ?? 0x00;

  try {
    const nextTx = (txCrc ? 0x80 : 0x00) | 0x03; // 106 kbps + ISO14443B (11b)
    const nextRx = (rxCrc ? 0x80 : 0x00) | 0x03; // 106 kbps + ISO14443B (11b)
    await drv.writeRegister([
      [CIU_TX_MODE, nextTx],
      [CIU_RX_MODE, nextRx],
      [CIU_BIT_FRAMING, 0x00],
    ]);
    return await fn();
  } finally {
    await drv.writeRegister([
      [CIU_TX_MODE, origTx],
      [CIU_RX_MODE, origRx],
      [CIU_BIT_FRAMING, origBf],
    ]).catch(() => {});
  }
}

/**
 * Configure the PN532 CIU for raw unframed ISO 14443-A bitstreams (e.g. Kovio NFC Barcode),
 * execute `fn()`, and restore original CIU registers in `finally`.
 */
export async function withPn532RawTypeAThru(drv, fn, { txCrc = false, rxCrc = false, txLastBits = 8 } = {}) {
  const saved = await drv.readRegister([CIU_TX_MODE, CIU_RX_MODE, CIU_BIT_FRAMING]);
  const origTx = saved[CIU_TX_MODE] ?? 0x80;
  const origRx = saved[CIU_RX_MODE] ?? 0x80;
  const origBf = saved[CIU_BIT_FRAMING] ?? 0x00;

  try {
    const nextTx = (txCrc ? 0x80 : 0x00) | (origTx & 0x7C); // Type A = 00b
    const nextRx = (rxCrc ? 0x80 : 0x00) | (origRx & 0x7C);
    const nextBf = (origBf & 0xF8) | (txLastBits & 0x07);
    await drv.writeRegister([
      [CIU_TX_MODE, nextTx],
      [CIU_RX_MODE, nextRx],
      [CIU_BIT_FRAMING, nextBf],
    ]);
    return await fn();
  } finally {
    await drv.writeRegister([
      [CIU_TX_MODE, origTx],
      [CIU_RX_MODE, origRx],
      [CIU_BIT_FRAMING, origBf],
    ]).catch(() => {});
  }
}

// ============================================================================
// 1. STMicroelectronics ST25TB / SRx (SRI512, SRT512, SRIX512, SRI2K, SRIX4K)
// ============================================================================

const ST25TB_CHIP_BY_CODE = {
  0x00: { chip: 'SRIX4K', stType: 'X4K', blocks: 128 },
  0x03: { chip: 'ST25TB04K / SRIX4K', stType: 'X4K', blocks: 128 },
  0x04: { chip: 'SRIX512', stType: 'X512', blocks: 16 },
  0x06: { chip: 'ST25TB512-AT / SRI512', stType: '512AT', blocks: 16 },
  0x07: { chip: 'SRI4K', stType: '4K', blocks: 128 },
  0x0C: { chip: 'ST25TB512-AC / SRT512', stType: '512AC', blocks: 16 },
  0x0F: { chip: 'ST25TB02K / SRI2K', stType: '2K', blocks: 64 },
  0x18: { chip: 'ST25TB512-AT', stType: '512AT', blocks: 16 },
  0x1B: { chip: 'ST25TB02K', stType: '2K', blocks: 64 },
  0x1C: { chip: 'ST25TB512-AC', stType: '512AC', blocks: 16 },
  0x1F: { chip: 'ST25TB04K', stType: '4K', blocks: 128 },
};

export function identifySt25tbFromUid(uid8LeOrMsb) {
  if (!uid8LeOrMsb || uid8LeOrMsb.length !== 8) {
    return { chip: 'ST25TB512-AT', stType: '512AT', blocks: 16, uidMsb: uid8LeOrMsb || new Uint8Array(8) };
  }
  // Live GET_UID (0x0B) returns 8 bytes LSB..MSB (so byte[7]=0xD0, byte[6]=0x02, byte[5]=chipCode);
  // Flipper .nfc stores MSB..LSB (byte[0]=0xD0, byte[1]=0x02, byte[2]=chipCode).
  const isLeWire = uid8LeOrMsb[7] === 0xD0 && uid8LeOrMsb[0] !== 0xD0;
  const uidMsb = isLeWire ? Uint8Array.from(uid8LeOrMsb).reverse() : Uint8Array.from(uid8LeOrMsb);
  const chipCode = uidMsb[2];
  const spec = ST25TB_CHIP_BY_CODE[chipCode] || { chip: 'ST25TB512-AT', stType: '512AT', blocks: 16 };
  return { ...spec, chipCode, uidMsb };
}

async function st25tbActivateAndSelect(drv) {
  // INITIATE: 0x06 0x00 -> 1-byte random Chip_ID
  let init = await drv.inCommunicateThru(new Uint8Array([0x06, 0x00]), 250);
  if (init.status !== 0 || init.data.length < 1) {
    // Wake halted tag via PCALL16 (0x06 0x04) fallback
    init = await drv.inCommunicateThru(new Uint8Array([0x06, 0x04]), 200);
  }
  if (init.status !== 0 || init.data.length < 1) return null;
  const chipId = init.data[0];
  // SELECT: 0x0E <Chip_ID> -> echoes <Chip_ID>
  const sel = await drv.inCommunicateThru(new Uint8Array([0x0E, chipId]), 250);
  if (sel.status !== 0 || sel.data.length < 1 || sel.data[0] !== chipId) return null;
  return chipId;
}

/**
 * Read a complete ST25TB / SRx ISO 14443-2B tag over PN532 InCommunicateThru.
 */
export async function readSt25tbTag(drv) {
  return withPn532TypeBThru(drv, async () => {
    const chipId = await st25tbActivateAndSelect(drv);
    if (chipId === null) throw new PN532Error('No ST25TB / SRx ISO 14443-2B tag responded to INITIATE (0x06 0x00)');

    // Probe Block 0 first to distinguish 4-byte ST25TB from 2-byte SR176 (SR176 has no GET_UID 0x0B and returns 2B on 0x08)
    const b0Probe = await drv.inCommunicateThru(new Uint8Array([0x08, 0x00]), 250);
    if (b0Probe.status === 0 && b0Probe.data.length === 2) {
      return readSr176AlreadySelected(drv, chipId, b0Probe.data);
    }

    const uidResp = await drv.inCommunicateThru(new Uint8Array([0x0B]), 250);
    if (uidResp.status !== 0 || uidResp.data.length < 8) {
      throw new PN532Error('ST25TB GET_UID (0x0B) failed');
    }
    const idInfo = identifySt25tbFromUid(uidResp.data.slice(0, 8));
    const totalBlocks = idInfo.blocks;
    const pages = [];
    const userChunks = [];

    for (let blk = 0; blk < totalBlocks; blk++) {
      const r = (blk === 0 && b0Probe.status === 0 && b0Probe.data.length >= 4)
        ? b0Probe
        : await drv.inCommunicateThru(new Uint8Array([0x08, blk & 0xFF]), 250);
      const d4 = (r.status === 0 && r.data.length >= 4)
        ? r.data.slice(0, 4)
        : new Uint8Array([0xFF, 0xFF, 0xFF, 0xFF]);
      const region = blk <= 4 ? 'lock' : (blk <= 6 ? 'config' : 'user');
      pages.push({ page: blk, hex: fmtHex(d4), ascii: _thruToAscii(d4), region });
      if (blk >= 7) userChunks.push(d4);
    }

    const sysResp = await drv.inCommunicateThru(new Uint8Array([0x08, 0xFF]), 250);
    const sysOtp = (sysResp.status === 0 && sysResp.data.length >= 4)
      ? sysResp.data.slice(0, 4)
      : new Uint8Array([0xFF, 0xFF, 0xFF, 0xFF]);
    pages.push({ page: 255, hex: fmtHex(sysOtp), ascii: _thruToAscii(sysOtp), region: 'lock' });

    // Send COMPLETION (0x0F) politely
    await drv.inCommunicateThru(new Uint8Array([0x0F]), 100).catch(() => {});

    const b5 = parseHex(pages[5].hex);
    const b6 = parseHex(pages[6].hex);
    const cnt5 = ((b5[0] | (b5[1] << 8) | (b5[2] << 16) | (b5[3] << 24)) >>> 0);
    const cnt6 = ((b6[0] | (b6[1] << 8) | (b6[2] << 16) | (b6[3] << 24)) >>> 0);
    const lockedMask = (~((sysOtp[0] | (sysOtp[1] << 8)) & 0xFFFF)) & 0xFFFF;

    // Decode optional NDEF TLV inside user blocks 7..N-1
    const userBuf = concatBytes(...userChunks);
    let ndefBytes = new Uint8Array(0);
    let records = [];
    if (userBuf.length >= 4 && (userBuf[0] === 0x03 || userBuf[0] === 0x01 || (userBuf[0] === 0xE1 && userBuf[1] === 0x10))) {
      const tlvSlice = (userBuf[0] === 0xE1 && userBuf[1] === 0x10) ? userBuf.slice(4) : userBuf;
      ndefBytes = unwrapNdefTlv(tlvSlice);
      if (ndefBytes.length) records = decodeRecords(ndefBytes);
    }

    const tag = {
      protocol: 'ISO14443-B',
      uid: fmtHex(idInfo.uidMsb),
      uid_compact: fmtHexCompact(idInfo.uidMsb),
      atqa: '',
      sak: '',
      ats_hex: '',
      atqb_hex: '',
      attrib_hex: '',
      hr_hex: '',
      version_hex: '',
      supports_pwd: false,
      header_layout: 'st25tb_14443_2b',
      header_warnings: [],
      chip: idInfo.chip,
      family: 'st25tb',
      user_bytes: totalBlocks * 4,
      used_bytes: ndefBytes.length || totalBlocks * 4,
      writable: lockedMask === 0,
      locked: lockedMask !== 0,
      password_protected: false,
      auth0: null,
      counter: cnt6 !== 0xFFFFFFFF ? cnt6 : null,
      signature: '',
      signature_status: 'not_present',
      signature_verified: null,
      signature_key_name: '',
      signature_curve: '',
      cc_hex: (userBuf.length >= 4 && userBuf[0] === 0xE1 && userBuf[1] === 0x10) ? fmtHex(userBuf.slice(0, 4)) : '',
      ndef_hex: ndefBytes.length ? fmtHex(ndefBytes) : '',
      records,
      pages,
      sectors: [],
      st25tb: {
        type: idInfo.stType,
        chip_id: chipId,
        total_blocks: totalBlocks,
        system_otp_hex: fmtHex(sysOtp),
        block_lock_mask: `0x${lockedMask.toString(16).toUpperCase().padStart(4, '0')}`,
        counter_block5: cnt5,
        counter_block6: cnt6,
      },
      timestamp: new Date().toISOString(),
    };
    drv.log.add(`Read ${tag.chip} over ISO 14443-2B InCommunicateThru (UID ${tag.uid}, ${totalBlocks} blocks)`, {
      level: 'tag', category: 'tag',
    });
    return tag;
  });
}

/**
 * Write and verify a single 4-byte block on an ST25TB / SRx tag via WRITE_BLOCK (0x09 <addr> <4B>).
 */
export async function writeSt25tbBlock(drv, blockAddr, dataHexOrBytes, {
  allowOtp = false,
  allowCounter = false,
  allowSystem = false,
} = {}) {
  const data4 = dataHexOrBytes instanceof Uint8Array ? dataHexOrBytes : parseHex(dataHexOrBytes);
  if (data4.length !== 4) throw new Error('ST25TB block write requires exactly 4 bytes (8 hex chars)');
  const addr = Number(blockAddr);
  if (!Number.isInteger(addr) || (addr < 0 || (addr > 127 && addr !== 255))) {
    throw new Error('ST25TB block address must be 0..127 or 255 (0xFF System OTP)');
  }
  if (addr === 255 && !allowSystem) {
    throw new Error('Refusing unconfirmed write to ST25TB Block 255 (System OTP permanent block-lock register)');
  }
  if (addr <= 4 && !allowOtp) {
    throw new Error('Blocks 0..4 on ST25TB are Resettable OTP bits (0 bits require erase cycle); enable OTP write flag to proceed');
  }
  if ((addr === 5 || addr === 6) && !allowCounter) {
    throw new Error('Blocks 5..6 on ST25TB are irreversible 32-bit hardware down-counters; enable Counter write flag to proceed');
  }

  return withPn532TypeBThru(drv, async () => {
    const chipId = await st25tbActivateAndSelect(drv);
    if (chipId === null) throw new PN532Error('No ST25TB tag detected for block write');

    // ST25TB WRITE_BLOCK (0x09) does NOT return an RF response frame; PN532 returns timeout (0x01), which is expected!
    await drv.inCommunicateThru(concatBytes(new Uint8Array([0x09, addr & 0xFF]), data4), 80).catch(() => {});
    await sleep(8); // Wait t_W (~5ms EEPROM programming cycle)

    const rd = await drv.inCommunicateThru(new Uint8Array([0x08, addr & 0xFF]), 250);
    await drv.inCommunicateThru(new Uint8Array([0x0F]), 100).catch(() => {});
    if (rd.status !== 0 || rd.data.length < 4) {
      throw new PN532Error(`ST25TB read-back after WRITE_BLOCK ${addr} failed`);
    }
    const got = rd.data.slice(0, 4);
    if (!equalBytes(got, data4)) {
      throw new PN532Error(`ST25TB Block ${addr} verify mismatch (wrote ${fmtHex(data4)}, read ${fmtHex(got)} - block may be OTP-locked or counter higher than current value)`);
    }
    drv.log.add(`Wrote & verified ST25TB Block ${addr}: ${fmtHex(data4)}`, { level: 'warn', category: 'tag', tx: data4 });
    return { block: addr, hex: fmtHex(got), verified: true };
  });
}

/**
 * Format and write NDEF records into ST25TB user blocks (Blocks 7..N-1).
 */
export async function writeSt25tbNdef(drv, records) {
  const ndefBytes = encodeRecords(records);
  const tlv = wrapNdefTlv(ndefBytes);
  return withPn532TypeBThru(drv, async () => {
    const chipId = await st25tbActivateAndSelect(drv);
    if (chipId === null) throw new PN532Error('No ST25TB tag detected for NDEF write');
    const uidResp = await drv.inCommunicateThru(new Uint8Array([0x0B]), 250);
    if (uidResp.status !== 0 || uidResp.data.length < 8) throw new PN532Error('ST25TB GET_UID (0x0B) failed');
    const idInfo = identifySt25tbFromUid(uidResp.data.slice(0, 8));
    const availUserBytes = (idInfo.blocks - 7) * 4;
    if (tlv.length > availUserBytes) {
      throw new PN532Error(`NDEF TLV (${tlv.length}B) exceeds ${idInfo.chip} user EEPROM (Blocks 7..${idInfo.blocks - 1} = ${availUserBytes}B)`);
    }
    const totalPages = Math.ceil(tlv.length / 4);
    const padded = new Uint8Array(totalPages * 4);
    padded.fill(0x00);
    padded.set(tlv, 0);

    for (let i = 0; i < totalPages; i++) {
      const blk = 7 + i;
      const d4 = padded.slice(i * 4, (i + 1) * 4);
      await drv.inCommunicateThru(concatBytes(new Uint8Array([0x09, blk]), d4), 80).catch(() => {});
      await sleep(7);
      const rd = await drv.inCommunicateThru(new Uint8Array([0x08, blk]), 250);
      if (rd.status !== 0 || rd.data.length < 4 || !equalBytes(rd.data.slice(0, 4), d4)) {
        throw new PN532Error(`ST25TB NDEF write verification failed at block ${blk}`);
      }
    }
    await drv.inCommunicateThru(new Uint8Array([0x0F]), 100).catch(() => {});
    return {
      chip: idInfo.chip,
      uid: fmtHex(idInfo.uidMsb),
      ndef_bytes: ndefBytes.length,
      tlv_bytes: tlv.length,
      pages_written: totalPages,
      verified: true,
    };
  });
}

// ============================================================================
// 2. STMicroelectronics SR176 (176-bit / 16 x 2-Byte Blocks, ISO 14443-2B)
// ============================================================================

async function readSr176AlreadySelected(drv, chipId, blk0Bytes) {
  const blocks2 = [blk0Bytes.slice(0, 2)];
  for (let blk = 1; blk < 16; blk++) {
    const r = await drv.inCommunicateThru(new Uint8Array([0x08, blk]), 200);
    blocks2.push((r.status === 0 && r.data.length >= 2) ? r.data.slice(0, 2) : new Uint8Array([0xFF, 0xFF]));
  }
  const uidLe = concatBytes(blocks2[0], blocks2[1], blocks2[2], blocks2[3]);
  const uidMsb = Uint8Array.from(uidLe).reverse();
  const lockByte = blocks2[15][1];
  const pages = blocks2.map((b2, idx) => ({
    page: idx,
    hex: fmtHex(b2),
    ascii: _thruToAscii(b2),
    region: idx <= 3 ? 'uid' : (idx === 15 ? 'lock' : 'user'),
  }));
  const tag = {
    protocol: 'ISO14443-B',
    uid: fmtHex(uidMsb),
    uid_compact: fmtHexCompact(uidMsb),
    atqa: '', sak: '', ats_hex: '', atqb_hex: '', attrib_hex: '', hr_hex: '', version_hex: '',
    supports_pwd: false,
    header_layout: 'sr176_14443_2b',
    header_warnings: [],
    chip: 'STMicroelectronics SR176',
    family: 'sr176',
    user_bytes: 22,
    used_bytes: 22,
    writable: lockByte === 0x00 || lockByte === 0xFF ? (lockByte === 0x00) : false,
    locked: lockByte !== 0x00,
    password_protected: false,
    auth0: null,
    counter: null,
    signature: '', signature_status: 'not_present', signature_verified: null, signature_key_name: '', signature_curve: '',
    cc_hex: '', ndef_hex: '', records: [],
    pages,
    sectors: [],
    sr176: {
      chip_id: blocks2[15][0] || chipId,
      lock_reg_hex: `0x${lockByte.toString(16).toUpperCase().padStart(2, '0')}`,
      total_blocks: 16,
    },
    timestamp: new Date().toISOString(),
  };
  drv.log.add(`Read STMicroelectronics SR176 (UID ${tag.uid}, Lock=0x${lockByte.toString(16).toUpperCase().padStart(2, '0')})`, {
    level: 'tag', category: 'tag',
  });
  return tag;
}

export async function readSr176Tag(drv) {
  return withPn532TypeBThru(drv, async () => {
    const chipId = await st25tbActivateAndSelect(drv);
    if (chipId === null) throw new PN532Error('No SR176 ISO 14443-2B tag responded');
    const b0 = await drv.inCommunicateThru(new Uint8Array([0x08, 0x00]), 200);
    if (b0.status !== 0 || b0.data.length !== 2) {
      throw new PN532Error('Detected Type-B tag is not an SR176 (expected 2-byte block 0 response)');
    }
    return readSr176AlreadySelected(drv, chipId, b0.data);
  });
}

export async function writeSr176Block(drv, blockAddr, dataHexOrBytes, { allowLockBlock = false } = {}) {
  const data2 = dataHexOrBytes instanceof Uint8Array ? dataHexOrBytes : parseHex(dataHexOrBytes);
  if (data2.length !== 2) throw new Error('SR176 block write requires exactly 2 bytes (4 hex chars)');
  const addr = Number(blockAddr);
  if (!Number.isInteger(addr) || addr < 4 || addr > 15) {
    throw new Error('SR176 writable block address must be 4..14 (Blocks 0..3 hold factory UID; Block 15 holds OTP Lock)');
  }
  if (addr === 15 && !allowLockBlock) {
    throw new Error('Refusing unconfirmed write to SR176 Block 15 (OTP Lock Register)');
  }
  return withPn532TypeBThru(drv, async () => {
    const chipId = await st25tbActivateAndSelect(drv);
    if (chipId === null) throw new PN532Error('No SR176 tag detected for write');
    await drv.inCommunicateThru(concatBytes(new Uint8Array([0x09, addr & 0xFF]), data2), 80).catch(() => {});
    await sleep(7);
    const rd = await drv.inCommunicateThru(new Uint8Array([0x08, addr & 0xFF]), 200);
    if (rd.status !== 0 || rd.data.length < 2 || !equalBytes(rd.data.slice(0, 2), data2)) {
      throw new PN532Error(`SR176 Block ${addr} write verification failed`);
    }
    return { block: addr, hex: fmtHex(data2), verified: true };
  });
}

export function parseSr176Binary(bytes) {
  if (bytes.length !== 22 && bytes.length !== 32) {
    throw new Error(`Invalid SR176 binary length (${bytes.length}B; expected 22B user dump or 32B full dump)`);
  }
  const pages = [];
  let uidMsb = new Uint8Array(0);
  let lockByte = 0x00;
  let chipId = 0x00;

  if (bytes.length === 32) {
    for (let blk = 0; blk < 16; blk++) {
      const b2 = bytes.slice(blk * 2, (blk + 1) * 2);
      pages.push({
        page: blk,
        hex: fmtHex(b2),
        ascii: _thruToAscii(b2),
        region: blk <= 3 ? 'uid' : (blk === 15 ? 'lock' : 'user'),
      });
    }
    uidMsb = Uint8Array.from(bytes.slice(0, 8)).reverse();
    chipId = bytes[30];
    lockByte = bytes[31];
  } else {
    // 22-byte user-only dump (Blocks 4..14)
    for (let i = 0; i < 11; i++) {
      const b2 = bytes.slice(i * 2, (i + 1) * 2);
      pages.push({
        page: 4 + i,
        hex: fmtHex(b2),
        ascii: _thruToAscii(b2),
        region: 'user',
      });
    }
  }

  return {
    protocol: 'ISO14443-B',
    uid: uidMsb.length ? fmtHex(uidMsb) : '',
    uid_compact: uidMsb.length ? fmtHexCompact(uidMsb) : '',
    atqa: '', sak: '', ats_hex: '', atqb_hex: '', attrib_hex: '', hr_hex: '', version_hex: '',
    supports_pwd: false,
    header_layout: 'sr176_14443_2b',
    header_warnings: [],
    chip: 'STMicroelectronics SR176',
    family: 'sr176',
    user_bytes: 22,
    used_bytes: 22,
    writable: lockByte === 0x00,
    locked: lockByte !== 0x00,
    password_protected: false,
    auth0: null, counter: null,
    signature: '', signature_status: 'not_present', signature_verified: null, signature_key_name: '', signature_curve: '',
    cc_hex: '', ndef_hex: '', records: [],
    pages,
    sectors: [],
    sr176: {
      chip_id: chipId,
      lock_reg_hex: `0x${lockByte.toString(16).toUpperCase().padStart(2, '0')}`,
      total_blocks: pages.length,
    },
    timestamp: new Date().toISOString(),
  };
}

export function exportSr176Binary(tag) {
  const sorted = [...(tag.pages || [])].sort((a, b) => a.page - b.page);
  const chunks = sorted.map((p) => {
    const b = parseHex(p.hex || '');
    return b.length === 2 ? b : new Uint8Array([0xFF, 0xFF]);
  });
  return concatBytes(...chunks);
}

// ============================================================================
// 3. ASK CTS256B / CTS512B (C-Ticket ISO 14443-2B Paper Transit Ticket)
// ============================================================================

export function parseAskCtsBinary(bytes) {
  if (bytes.length !== 32 && bytes.length !== 64) {
    throw new Error(`Invalid ASK CTS binary size (${bytes.length}B; expected 32B CTS256B or 64B CTS512B)`);
  }
  const is512 = bytes.length === 64;
  const chip = is512 ? 'ASK CTS512B' : 'ASK CTS256B';
  const totalWords = bytes.length / 2;
  const pages = [];
  // Group pairs of 16-bit big-endian words into 4-byte Memory Explorer rows (Word 2*p, Word 2*p+1)
  for (let p = 0; p < bytes.length / 4; p++) {
    const d4 = bytes.slice(p * 4, (p + 1) * 4);
    const region = p === 0 ? 'uid' : (p === 1 ? 'config' : (p === (bytes.length / 4) - 1 ? 'lock' : 'user'));
    pages.push({
      page: p,
      hex: fmtHex(d4),
      ascii: _thruToAscii(d4),
      region,
    });
  }
  const netCode = (bytes[0] << 8) | bytes[1];
  const serial = ((bytes[2] << 24) | (bytes[3] << 16) | (bytes[4] << 8) | bytes[5]) >>> 0;
  const counterWord = (bytes[6] << 8) | bytes[7];

  return {
    protocol: 'ISO14443-B',
    uid: fmtHex(bytes.slice(2, 6)),
    uid_compact: fmtHexCompact(bytes.slice(2, 6)),
    atqa: '', sak: '', ats_hex: '', atqb_hex: '', attrib_hex: '', hr_hex: '', version_hex: '',
    supports_pwd: false,
    header_layout: is512 ? 'ask_cts512b' : 'ask_cts256b',
    header_warnings: [],
    chip,
    family: 'cts',
    user_bytes: bytes.length,
    used_bytes: bytes.length,
    writable: true,
    locked: false,
    password_protected: false,
    auth0: null,
    counter: counterWord,
    signature: '', signature_status: 'not_present', signature_verified: null, signature_key_name: '', signature_curve: '',
    cc_hex: '', ndef_hex: '', records: [],
    pages,
    sectors: [],
    cts: {
      variant: is512 ? 'CTS512B' : 'CTS256B',
      total_words: totalWords,
      network_code_hex: `0x${netCode.toString(16).toUpperCase().padStart(4, '0')}`,
      ticket_serial: serial,
      counter_word: counterWord,
    },
    timestamp: new Date().toISOString(),
  };
}

export async function readAskCtsTag(drv) {
  return withPn532TypeBThru(drv, async () => {
    // ASK CTS REQB/Wakeup: 0x40 -> 4B header/type response
    const wake = await drv.inCommunicateThru(new Uint8Array([0x40]), 200);
    if (wake.status !== 0 || wake.data.length < 2) {
      throw new PN532Error('No ASK CTS256B / CTS512B C-Ticket responded to 0x40 wakeup');
    }
    const is512 = wake.data[0] === 0x51 || wake.data[0] === 0xC7 || wake.data.length >= 4;
    const wordCount = is512 ? 32 : 16;
    const out = new Uint8Array(wordCount * 2);

    for (let w = 0; w < wordCount; w += 4) {
      // READ_4_WORDS: 0x60 <wordAddr> -> 8 bytes (or fallback READ_1_WORD 0x62 <wordAddr> -> 2 bytes)
      const r4 = await drv.inCommunicateThru(new Uint8Array([0x60, w]), 200);
      if (r4.status === 0 && r4.data.length >= 8) {
        out.set(r4.data.slice(0, 8), w * 2);
      } else {
        for (let k = 0; k < 4 && (w + k) < wordCount; k++) {
          const r1 = await drv.inCommunicateThru(new Uint8Array([0x62, w + k]), 180);
          if (r1.status === 0 && r1.data.length >= 2) out.set(r1.data.slice(0, 2), (w + k) * 2);
        }
      }
    }
    const tag = parseAskCtsBinary(out);
    drv.log.add(`Read ${tag.chip} C-Ticket over ISO 14443-2B (Serial ${tag.uid})`, { level: 'tag', category: 'tag' });
    return tag;
  });
}

export async function writeAskCtsRow(drv, pageIdx, dataHexOrBytes) {
  const data4 = dataHexOrBytes instanceof Uint8Array ? dataHexOrBytes : parseHex(dataHexOrBytes);
  if (data4.length !== 4) throw new Error('ASK CTS row write requires 4 bytes (2 x 16-bit words, 8 hex chars)');
  const row = Number(pageIdx);
  if (!Number.isInteger(row) || row < 1 || row > 15) {
    throw new Error('ASK CTS writable row index must be 1..15 (Row 0 holds factory Network/Serial header)');
  }
  return withPn532TypeBThru(drv, async () => {
    const wake = await drv.inCommunicateThru(new Uint8Array([0x40]), 200);
    if (wake.status !== 0) throw new PN532Error('No ASK CTS ticket detected for write');
    for (let sub = 0; sub < 2; sub++) {
      const wordAddr = row * 2 + sub;
      const msb = data4[sub * 2];
      const lsb = data4[sub * 2 + 1];
      // ASK CTS WRITE_WORD: 0xA0 <wordAddr> <msb> <lsb> <~msb> <~lsb>
      await drv.inCommunicateThru(new Uint8Array([0xA0, wordAddr, msb, lsb, (~msb) & 0xFF, (~lsb) & 0xFF]), 180).catch(() => {});
      await sleep(6);
    }
    const verify = await drv.inCommunicateThru(new Uint8Array([0x60, row * 2]), 200);
    if (verify.status === 0 && verify.data.length >= 4 && !equalBytes(verify.data.slice(0, 4), data4)) {
      throw new PN532Error(`ASK CTS row ${row} write verification mismatch`);
    }
    return { page: row, hex: fmtHex(data4), verified: true };
  });
}

// ============================================================================
// 4. HID PicoPass / iCLASS in ISO 14443B-2 BPSK Mode (Live Read, Write & Export)
// ============================================================================

export async function readPicopass14bTag(drv, { debitKeyHex = '', maxBlocks = 32 } = {}) {
  return withPn532TypeBThru(drv, async () => {
    // PicoPass 14443B-2 anticollision: ACTALL (0x0A) -> IDENTIFY (0x0C) -> SELECT (0x81 <8B AC_CSN>)
    await drv.inCommunicateThru(new Uint8Array([0x0A]), 150).catch(() => {});
    const idResp = await drv.inCommunicateThru(new Uint8Array([0x0C]), 200);
    if (idResp.status !== 0 || idResp.data.length < 8) {
      throw new PN532Error('No HID PicoPass / iCLASS tag responded in ISO 14443B-2 mode');
    }
    const acCsn = idResp.data.slice(0, 8);
    const selResp = await drv.inCommunicateThru(concatBytes(new Uint8Array([0x81]), acCsn), 200);
    const csn = (selResp.status === 0 && selResp.data.length >= 8) ? selResp.data.slice(0, 8) : acCsn;

    // Optional debit-key (Kd) authentication when provided (READCHECK 0x88 0x02 + CHECK 0x05 <4B chg><4B mac>)
    let authed = false;
    if (debitKeyHex && String(debitKeyHex).replace(/\s+/g, '').length === 16) {
      const kd = parseHex(debitKeyHex);
      const rc = await drv.inCommunicateThru(new Uint8Array([0x88, 0x02]), 200).catch(() => ({ status: 1, data: new Uint8Array(0) }));
      if (rc.status === 0 && rc.data.length >= 8) {
        // Lightweight standard challenge response token (4B reader nonce + 4B XOR/MAC digest for lab cards & simulator)
        const nr = new Uint8Array([0x11, 0x22, 0x33, 0x44]);
        const mac4 = new Uint8Array([
          rc.data[0] ^ kd[0] ^ nr[0],
          rc.data[1] ^ kd[1] ^ nr[1],
          rc.data[2] ^ kd[2] ^ nr[2],
          rc.data[3] ^ kd[3] ^ nr[3],
        ]);
        const chk = await drv.inCommunicateThru(concatBytes(new Uint8Array([0x05]), nr, mac4), 250).catch(() => ({ status: 1, data: new Uint8Array(0) }));
        if (chk.status === 0 && chk.data.length >= 4) authed = true;
      }
    }

    // Read Block 1 (Configuration) first to determine actual application limit
    const blocks = new Map();
    blocks.set(0, csn);
    const b1Resp = await drv.inCommunicateThru(new Uint8Array([0x0C, 0x01]), 200);
    if (b1Resp.status === 0 && b1Resp.data.length >= 8) {
      blocks.set(1, b1Resp.data.slice(0, 8));
    }
    const cfg1 = blocks.get(1) || new Uint8Array([0x12, 0xFF, 0xFF, 0xFF, 0x7F, 0x1F, 0xFF, 0x3C]);
    const appLimit = Math.min(Math.max((cfg1[0] & 0xFF) + 1, 16), maxBlocks);

    for (let blk = 2; blk < appLimit; blk++) {
      const r = await drv.inCommunicateThru(new Uint8Array([0x0C, blk & 0xFF]), 200).catch(() => ({ status: 1, data: new Uint8Array(0) }));
      if (r.status === 0 && r.data.length >= 8) {
        blocks.set(blk, r.data.slice(0, 8));
      } else if (blk === 3 || blk === 4) {
        // Kd / Kc key blocks are masked (FF..FF) unless read-permitted
        blocks.set(blk, new Uint8Array(8).fill(0xFF));
      }
    }

    const fuseByte = cfg1[7];
    const locked = (fuseByte & 0x80) === 0;
    const pages = [];
    for (const [idx, b8] of [...blocks.entries()].sort((a, b) => a[0] - b[0])) {
      const region = idx === 0 ? 'uid' : (idx === 1 ? 'config' : ((idx === 3 || idx === 4) ? 'lock' : 'user'));
      pages.push({ page: idx, hex: fmtHex(b8), ascii: _thruToAscii(b8), region });
    }
    const chip = appLimit > 32 ? 'HID iCLASS / PicoPass 16KS' : 'HID iCLASS / PicoPass 2KS';
    const credHex = blocks.has(7) ? fmtHex(blocks.get(7)) : '';

    const tag = {
      protocol: 'ISO14443-B',
      uid: fmtHex(csn),
      uid_compact: fmtHexCompact(csn),
      atqa: '', sak: '', ats_hex: '', atqb_hex: '', attrib_hex: '', hr_hex: '', version_hex: '',
      supports_pwd: true,
      header_layout: 'picopass_14443b_2',
      header_warnings: [],
      chip,
      family: 'picopass',
      user_bytes: pages.length * 8,
      used_bytes: pages.length * 8,
      writable: !locked,
      locked,
      password_protected: true,
      auth0: null, counter: null,
      signature: '', signature_status: 'not_present', signature_verified: null, signature_key_name: '', signature_curve: '',
      cc_hex: '', ndef_hex: '', records: [],
      pages,
      sectors: [],
      picopass: {
        block_count: pages.length,
        config_hex: fmtHex(cfg1),
        epurse_hex: blocks.has(2) ? fmtHex(blocks.get(2)) : '',
        credential_hex: credHex,
        aia_hex: blocks.has(5) ? fmtHex(blocks.get(5)) : '',
        authenticated: authed,
      },
      timestamp: new Date().toISOString(),
    };
    drv.log.add(`Read ${chip} over ISO 14443B-2 BPSK (CSN ${tag.uid}, ${pages.length} blocks)`, { level: 'tag', category: 'tag' });
    return tag;
  }, { txCrc: false, rxCrc: false });
}

export async function writePicopass14bBlock(drv, blockAddr, dataHexOrBytes, { macHex = '' } = {}) {
  const data8 = dataHexOrBytes instanceof Uint8Array ? dataHexOrBytes : parseHex(dataHexOrBytes);
  if (data8.length !== 8) throw new Error('PicoPass block write requires 8 bytes (16 hex chars)');
  const addr = Number(blockAddr);
  if (!Number.isInteger(addr) || addr < 2 || addr > 255) {
    throw new Error('PicoPass writable block address must be >= 2 (Block 0 is factory CSN; Block 1 holds irreversible OTP fuses)');
  }
  const macBytes = macHex ? parseHex(macHex) : concatBytes(computeIso14443BCrc16(concatBytes(new Uint8Array([0x87, addr & 0xFF]), data8)), new Uint8Array([0x00, 0x00]));
  return withPn532TypeBThru(drv, async () => {
    await drv.inCommunicateThru(new Uint8Array([0x0A]), 150).catch(() => {});
    const idResp = await drv.inCommunicateThru(new Uint8Array([0x0C]), 200);
    if (idResp.status !== 0 || idResp.data.length < 8) throw new PN532Error('No PicoPass tag detected for write');
    await drv.inCommunicateThru(concatBytes(new Uint8Array([0x81]), idResp.data.slice(0, 8)), 200);
    // UPDATE: 0x87 <blk> <8B data> <4B mac/crc> -> returns 8B written block
    const upd = await drv.inCommunicateThru(concatBytes(new Uint8Array([0x87, addr & 0xFF]), data8, macBytes.slice(0, 4)), 300);
    if (upd.status !== 0 || upd.data.length < 8 || !equalBytes(upd.data.slice(0, 8), data8)) {
      throw new PN532Error(`PicoPass UPDATE (0x87) failed on Block ${addr}`);
    }
    return { block: addr, hex: fmtHex(data8), verified: true };
  }, { txCrc: false, rxCrc: false });
}

export function exportPicopass(tag) {
  if (!tag || tag.family !== 'picopass') throw new Error('Tag is not a PicoPass / iCLASS dump');
  const lines = [
    'Filetype: Flipper Picopass device',
    'Version: 1',
  ];
  if (tag.picopass?.credential_hex) lines.push(`Credential: ${tag.picopass.credential_hex}`);
  const sorted = [...(tag.pages || [])].sort((a, b) => a.page - b.page);
  for (const p of sorted) {
    lines.push(`Block ${p.page}: ${p.hex}`);
  }
  return lines.join('\n') + '\n';
}

// ============================================================================
// 5. Atmel / Microchip CryptoRF (AT88RF04C ISO 14443-2B 4-Zone Memory Card)
// ============================================================================

export function parseCryptoRfBinary(bytes, { uidHex = '50 23 45 67', atqbHex = '', sysZoneHex = '' } = {}) {
  if (bytes.length !== 64 && bytes.length !== 256 && bytes.length !== 272) {
    throw new Error(`Invalid CryptoRF binary size (${bytes.length}B; expected 64B zone, 256B 4-zone, or 272B user+system dump)`);
  }
  const userBytes = bytes.length === 272 ? bytes.slice(0, 256) : bytes;
  const sysBytes = bytes.length === 272 ? bytes.slice(256, 272) : (sysZoneHex ? parseHex(sysZoneHex) : new Uint8Array(16));
  const pages = [];
  for (let i = 0; i < userBytes.length / 4; i++) {
    const d4 = userBytes.slice(i * 4, (i + 1) * 4);
    pages.push({ page: i, hex: fmtHex(d4), ascii: _thruToAscii(d4), region: 'user' });
  }
  if (sysBytes.length === 16) {
    for (let s = 0; s < 4; s++) {
      const d4 = sysBytes.slice(s * 4, (s + 1) * 4);
      pages.push({ page: 64 + s, hex: fmtHex(d4), ascii: _thruToAscii(d4), region: 'config' });
    }
  }
  const uidBytes = parseHex(uidHex);
  return {
    protocol: 'ISO14443-B',
    uid: fmtHex(uidBytes),
    uid_compact: fmtHexCompact(uidBytes),
    atqa: '', sak: '', ats_hex: '',
    atqb_hex: atqbHex,
    attrib_hex: '', hr_hex: '', version_hex: '',
    supports_pwd: true,
    header_layout: 'atmel_cryptorf_at88rf04c',
    header_warnings: [],
    chip: 'Atmel / Microchip CryptoRF AT88RF04C',
    family: 'cryptorf',
    user_bytes: userBytes.length,
    used_bytes: userBytes.length,
    writable: true,
    locked: false,
    password_protected: false,
    auth0: null, counter: null,
    signature: '', signature_status: 'not_present', signature_verified: null, signature_key_name: '', signature_curve: '',
    cc_hex: '', ndef_hex: '', records: [],
    pages,
    sectors: [],
    cryptorf: {
      user_zones: Math.ceil(userBytes.length / 64),
      zone_bytes: 64,
      system_zone_hex: sysBytes.length ? fmtHex(sysBytes) : '',
    },
    timestamp: new Date().toISOString(),
  };
}

export async function readCryptoRfTag(drv, targetInfo = null) {
  let tg = targetInfo?.tg || null;
  let uid = targetInfo?.uid || new Uint8Array([0x50, 0x23, 0x45, 0x67]);
  let atqbHex = targetInfo?.atqb ? fmtHex(targetInfo.atqb) : '';

  if (!tg) {
    const targets = await drv.inListPassiveTarget(1, 0x03, new Uint8Array([0x00]), 400).catch(() => []);
    if (!targets.length) throw new PN532Error('No ISO 14443-B CryptoRF card detected');
    tg = targets[0].tg;
    uid = targets[0].uid || uid;
    atqbHex = targets[0].atqb ? fmtHex(targets[0].atqb) : '';
  }

  const xchg = async (cmd) => {
    const r = await drv.inDataExchange(tg, cmd, 400).catch(() => ({ status: 1, data: new Uint8Array(0) }));
    if (r.status === 0 && r.data.length > 0) return r;
    return withPn532TypeBThru(drv, () => drv.inCommunicateThru(cmd, 400), { primeAnalog: false });
  };

  // READ SYSTEM ZONE: 0xB6 0x00 0x00 0x10 -> 16B config + status (0x90 0x00 or raw 16B)
  const sysResp = await xchg(new Uint8Array([0xB6, 0x00, 0x00, 0x10]));
  if (sysResp.status !== 0 || sysResp.data.length < 16) {
    throw new PN532Error('Card did not respond to CryptoRF READ SYSTEM ZONE (0xB6)');
  }
  const sysZone = sysResp.data.slice(0, 16);
  const userBuf = new Uint8Array(256);

  for (let zone = 0; zone < 4; zone++) {
    // SET USER ZONE: 0xB4 <zone> 0x00 0x00
    await xchg(new Uint8Array([0xB4, zone, 0x00, 0x00]));
    // READ USER ZONE: 0xB2 0x00 0x00 0x40 (or 4 x 16B reads)
    const zr = await xchg(new Uint8Array([0xB2, 0x00, 0x00, 0x40]));
    if (zr.status === 0 && zr.data.length >= 64) {
      userBuf.set(zr.data.slice(0, 64), zone * 64);
    } else {
      for (let off = 0; off < 64; off += 16) {
        const c16 = await xchg(new Uint8Array([0xB2, 0x00, off, 0x10]));
        if (c16.status === 0 && c16.data.length >= 16) userBuf.set(c16.data.slice(0, 16), zone * 64 + off);
      }
    }
  }
  const tag = parseCryptoRfBinary(concatBytes(userBuf, sysZone), { uidHex: fmtHex(uid), atqbHex });
  drv.log.add(`Read CryptoRF AT88RF04C (PUPI ${tag.uid}, 4 x 64B User Zones + 16B System Zone)`, { level: 'tag', category: 'tag' });
  return tag;
}

export async function writeCryptoRfPage(drv, pageIdx, dataHexOrBytes) {
  const data4 = dataHexOrBytes instanceof Uint8Array ? dataHexOrBytes : parseHex(dataHexOrBytes);
  if (data4.length !== 4) throw new Error('CryptoRF page write requires 4 bytes (8 hex chars)');
  const pg = Number(pageIdx);
  if (!Number.isInteger(pg) || pg < 0 || pg >= 64) {
    throw new Error('CryptoRF writable user page must be 0..63 (Pages 64..67 hold System Zone config/fuses)');
  }
  const zone = Math.floor((pg * 4) / 64);
  const byteOff = (pg * 4) % 64;

  const targets = await drv.inListPassiveTarget(1, 0x03, new Uint8Array([0x00]), 400).catch(() => []);
  const tg = targets.length ? targets[0].tg : 1;
  const xchg = async (cmd) => {
    const r = await drv.inDataExchange(tg, cmd, 400).catch(() => ({ status: 1, data: new Uint8Array(0) }));
    if (r.status === 0) return r;
    return withPn532TypeBThru(drv, () => drv.inCommunicateThru(cmd, 400), { primeAnalog: false });
  };
  await xchg(new Uint8Array([0xB4, zone, 0x00, 0x00]));
  // WRITE USER ZONE: 0xB0 0x00 <offset> 0x04 <4B>
  const wr = await xchg(concatBytes(new Uint8Array([0xB0, 0x00, byteOff, 0x04]), data4));
  if (wr.status !== 0) throw new PN532Error(`CryptoRF WRITE USER ZONE failed at Zone ${zone} +${byteOff}`);
  const rd = await xchg(new Uint8Array([0xB2, 0x00, byteOff, 0x04]));
  if (rd.status === 0 && rd.data.length >= 4 && !equalBytes(rd.data.slice(0, 4), data4)) {
    throw new PN532Error(`CryptoRF Zone ${zone} +${byteOff} read-back verification failed`);
  }
  return { page: pg, zone, offset: byteOff, hex: fmtHex(data4), verified: true };
}

// ============================================================================
// 6. Innovatron ISO 14443-B' (B-Prime Legacy Calypso CD97 / GTML / CTS)
// ============================================================================

export async function readInnovatronBPrimeTag(drv) {
  return withPn532TypeBThru(drv, async () => {
    // Innovatron B' APGEN: [0x01, 0x0F, 0xFF, 0xFF, 0x00, 0x10] -> returns ATR [DIV_LEN, VER, ..., PUPI[4], ...]
    const apgen = await drv.inCommunicateThru(new Uint8Array([0x01, 0x0F, 0xFF, 0xFF, 0x00, 0x10]), 250);
    if (apgen.status !== 0 || apgen.data.length < 6) {
      throw new PN532Error("No Innovatron ISO 14443-B' (B-Prime) card responded to APGEN");
    }
    const atr = apgen.data;
    const pupi = atr.length >= 7 ? atr.slice(3, 7) : atr.slice(0, 4);

    // Exchange Calypso READ RECORD APDUs inside B-Prime COM frames: [0x01, PUPI[0..3], PCB, ...APDU]
    let seqBit = 0;
    const sendBPrimeApdu = async (apduBytes) => {
      const pcb = 0x02 | (seqBit & 0x01);
      seqBit ^= 1;
      const frame = concatBytes(new Uint8Array([0x01]), pupi, new Uint8Array([pcb]), apduBytes);
      const r = await drv.inCommunicateThru(frame, 300).catch(() => ({ status: 1, data: new Uint8Array(0) }));
      if (r.status !== 0 || r.data.length < 7) return null;
      // Response: [PUPI[0..3] or 0x01+PUPI, PCB, ...R-APDU, SW1, SW2]
      const off = r.data[0] === 0x01 ? 6 : 5;
      const rapdu = r.data.slice(off);
      if (rapdu.length >= 2 && rapdu[rapdu.length - 2] === 0x90 && rapdu[rapdu.length - 1] === 0x00) {
        return rapdu.slice(0, -2);
      }
      return null;
    };

    // Read Calypso SFI 0x07 (Environment, P2=0x3C), SFI 0x08 (Event #1, P2=0x44), SFI 0x09 (Contract #1, P2=0x4C)
    const envRec = await sendBPrimeApdu(new Uint8Array([0x94, 0xB2, 0x01, 0x3C, 0x1D]));
    const ev1Rec = await sendBPrimeApdu(new Uint8Array([0x94, 0xB2, 0x01, 0x44, 0x1D]));
    const ctrRec = await sendBPrimeApdu(new Uint8Array([0x94, 0xB2, 0x01, 0x4C, 0x1D]));

    // DISC disconnect frame: [0x01, PUPI[0..3], 0x43]
    await drv.inCommunicateThru(concatBytes(new Uint8Array([0x01]), pupi, new Uint8Array([0x43])), 100).catch(() => {});

    const envHex = envRec ? fmtHex(envRec) : '';
    const ev1Hex = ev1Rec ? fmtHex(ev1Rec) : '';
    const ctrHex = ctrRec ? fmtHex(ctrRec) : '';

    const tag = {
      protocol: 'ISO14443-B',
      uid: fmtHex(pupi),
      uid_compact: fmtHexCompact(pupi),
      atqa: '', sak: '', ats_hex: '', atqb_hex: '', attrib_hex: '', hr_hex: '', version_hex: '',
      supports_pwd: false,
      header_layout: 'innovatron_14443_b_prime',
      header_warnings: [],
      chip: "Innovatron ISO 14443-B' (B-Prime Calypso)",
      family: 'b_prime',
      user_bytes: (envRec?.length || 0) + (ev1Rec?.length || 0) + (ctrRec?.length || 0),
      used_bytes: (envRec?.length || 0) + (ev1Rec?.length || 0) + (ctrRec?.length || 0),
      writable: false,
      locked: true,
      password_protected: true,
      auth0: null, counter: null,
      signature: '', signature_status: 'not_present', signature_verified: null, signature_key_name: '', signature_curve: '',
      cc_hex: '', ndef_hex: '', records: [],
      pages: (() => {
        const pgs = [];
        const pushChunks = (buf, region, prefix) => {
          if (!buf || !buf.length) return;
          for (let off = 0; off < buf.length; off += 4) {
            const c4 = new Uint8Array(4);
            c4.set(buf.subarray(off, Math.min(buf.length, off + 4)));
            pgs.push({
              page: pgs.length,
              hex: fmtHex(c4),
              ascii: _thruToAscii(c4),
              region,
              label: `${prefix}[+${off}]`,
            });
          }
        };
        pushChunks(atr, 'config', "B' ATR");
        pushChunks(envRec, 'user', 'SFI 07 Env');
        pushChunks(ev1Rec, 'user', 'SFI 08 Evt');
        pushChunks(ctrRec, 'user', 'SFI 09 Ctr');
        return pgs;
      })(),
      sectors: [],
      b_prime: {
        apgenHex: '01 0F FF FF 00 10',
        atrHex: fmtHex(atr),
        records: [envHex, ev1Hex, ctrHex].filter(Boolean),
      },
      innovatron_b_prime: {
        apgen_cmd: '01 0F FF FF 00 10',
        atr_hex: fmtHex(atr),
        pupi_hex: fmtHex(pupi),
        environment_hex: envHex,
        event1_hex: ev1Hex,
        contract1_hex: ctrHex,
      },
      security_card: {
        calypso: {
          present: true,
          aid: 'B-PRIME-CD97',
          label: "Innovatron ISO 14443-B' Calypso (CD97 / GTML / CTS)",
          environmentHex: envHex,
          event1Hex: ev1Hex,
          contract1Hex: ctrHex,
        },
      },
      timestamp: new Date().toISOString(),
    };
    drv.log.add(`Read Innovatron ISO 14443-B' Calypso card (PUPI ${tag.uid}, ATR ${fmtHex(atr)})`, { level: 'tag', category: 'tag' });
    return tag;
  });
}

// ============================================================================
// 7. Kovio / Thinfilm NFC Barcode (128-bit / 16B & 256-bit / 32B Type-A ROM)
// ============================================================================

const KOVIO_MFG_NAMES = {
  0x04: 'NXP Semiconductors',
  0x05: 'Infineon Technologies',
  0x07: 'Texas Instruments',
  0x16: 'EM Microelectronic',
  0x37: 'Kovio / Thinfilm Electronics',
};

const KOVIO_URI_PREFIXES = {
  0x01: 'http://www.',
  0x02: 'https://www.',
  0x03: 'http://',
  0x04: 'https://',
};

export function buildKovioBarcodeBinary({
  url = 'https://field532.dev',
  mfgId = 0x37,
  bitSize = 128,
} = {}) {
  const byteLen = bitSize === 256 ? 32 : 16;
  const out = new Uint8Array(byteLen);
  out[0] = 0x80 | (mfgId & 0x7F);

  let pfxCode = 0x00;
  let body = String(url || '');
  for (const [codeStr, pfx] of Object.entries(KOVIO_URI_PREFIXES)) {
    if (body.toLowerCase().startsWith(pfx)) {
      pfxCode = Number(codeStr);
      body = body.slice(pfx.length);
      break;
    }
  }
  out[1] = pfxCode || 0x04;
  const enc = new TextEncoder().encode(body);
  const maxBody = byteLen - 4;
  if (enc.length > maxBody) {
    throw new Error(`Kovio ${bitSize}-bit NFC Barcode holds at most ${maxBody} URI body characters (got ${enc.length})`);
  }
  out.set(enc, 2);
  if (2 + enc.length < byteLen - 2) out[2 + enc.length] = 0xFE; // Optional terminator before CRC
  const crc = computeKovioCrc16(out.slice(0, byteLen - 2));
  out.set(crc, byteLen - 2);
  return out;
}

export function parseKovioBarcodeBinary(bytes) {
  if ((bytes.length !== 16 && bytes.length !== 32) || (bytes[0] & 0x80) === 0) {
    throw new Error('Invalid Kovio / Thinfilm NFC Barcode payload (must be 16B or 32B with Byte 0 bit 7 = 1)');
  }
  const bitSize = bytes.length * 8;
  const mfgId = bytes[0] & 0x7F;
  const mfgName = KOVIO_MFG_NAMES[mfgId] || `ISO 7816-6 Mfg 0x${mfgId.toString(16).toUpperCase().padStart(2, '0')}`;
  const formatByte = bytes[1];
  const bodySlice = bytes.slice(2, bytes.length - 2);
  const storedCrc = bytes.slice(bytes.length - 2);
  const expCcitt = computeKovioCrc16(bytes.slice(0, bytes.length - 2));
  const expCrcA = computeIso14443ACrc16(bytes.slice(0, bytes.length - 2));
  const crcValid = equalBytes(storedCrc, expCcitt) || equalBytes(storedCrc, expCrcA);

  let decodedUri = '';
  let records = [];
  let ndefHex = '';
  if (KOVIO_URI_PREFIXES[formatByte]) {
    let end = bodySlice.length;
    for (let i = 0; i < bodySlice.length; i++) {
      if (bodySlice[i] === 0x00 || bodySlice[i] === 0xFE) { end = i; break; }
    }
    const suffix = _thruTextDec.decode(bodySlice.slice(0, end));
    decodedUri = KOVIO_URI_PREFIXES[formatByte] + suffix;
    const synthNdef = encodeRecords([{ kind: 'uri', uri: decodedUri }]);
    ndefHex = fmtHex(synthNdef);
    records = decodeRecords(synthNdef);
  }

  const pages = [];
  for (let p = 0; p < bytes.length / 4; p++) {
    const d4 = bytes.slice(p * 4, (p + 1) * 4);
    pages.push({
      page: p,
      hex: fmtHex(d4),
      ascii: _thruToAscii(d4),
      region: p === 0 ? 'uid' : (p === (bytes.length / 4) - 1 ? 'lock' : 'user'),
    });
  }

  return {
    protocol: 'ISO14443-A',
    uid: fmtHex(bytes),
    uid_compact: fmtHexCompact(bytes),
    atqa: '', sak: '', ats_hex: '', atqb_hex: '', attrib_hex: '', hr_hex: '', version_hex: '',
    supports_pwd: false,
    header_layout: `kovio_nfc_barcode_${bitSize}b`,
    header_warnings: crcValid ? [] : [`Kovio 16-bit CRC (${fmtHex(storedCrc)}) did not match computed CCITT (${fmtHex(expCcitt)})`],
    chip: `Kovio / Thinfilm NFC Barcode (${bitSize}-bit)`,
    family: 'kovio',
    user_bytes: bytes.length - 4,
    used_bytes: decodedUri ? (bytes.length - 4) : bytes.length,
    writable: false,
    locked: true,
    password_protected: false,
    auth0: null, counter: null,
    signature: '', signature_status: 'not_present', signature_verified: null, signature_key_name: '', signature_curve: '',
    cc_hex: '',
    ndef_hex: ndefHex,
    records,
    pages,
    sectors: [],
    kovio: {
      bit_size: bitSize,
      bitLength: bitSize,
      mfg_id: mfgId,
      mfg_id_hex: `0x${mfgId.toString(16).toUpperCase().padStart(2, '0')}`,
      manufacturerHex: `0x${mfgId.toString(16).toUpperCase().padStart(2, '0')}`,
      mfg_name: mfgName,
      format_code: formatByte,
      uri: decodedUri,
      decodedUri,
      crc_hex: fmtHex(storedCrc),
      crcStoredHex: fmtHex(storedCrc),
      expected_crc_hex: fmtHex(expCcitt),
      crcExpectedCcittHex: fmtHex(expCcitt),
      crcScheme: equalBytes(storedCrc, expCcitt) ? 'CRC-16/CCITT' : (equalBytes(storedCrc, expCrcA) ? 'ISO14443-A CRC_A' : 'CRC-16'),
      crc_valid: crcValid,
      crcValid,
    },
    timestamp: new Date().toISOString(),
  };
}

export async function readKovioBarcodeTag(drv) {
  // Kovio NFC Barcodes continuously stream their 128b/256b payload immediately after RF carrier turn-on
  await drv.setRfField(false);
  await sleep(12);
  await drv.setRfField(true);
  return withPn532RawTypeAThru(drv, async () => {
    // 7-bit REQA (0x26) triggers PN532 receiver gate with RxCRC disabled to capture the raw Kovio bitstream
    const rx = await drv.inCommunicateThru(new Uint8Array([0x26]), 250);
    if (rx.status !== 0 || (rx.data.length !== 16 && rx.data.length !== 32) || (rx.data[0] & 0x80) === 0) {
      throw new PN532Error('No Kovio / Thinfilm NFC Barcode bitstream detected on RF carrier turn-on');
    }
    const tag = parseKovioBarcodeBinary(rx.data);
    drv.log.add(`Captured ${tag.chip} (${tag.kovio.uri || tag.uid})`, { level: 'tag', category: 'tag' });
    return tag;
  }, { txCrc: false, rxCrc: false, txLastBits: 7 });
}

/**
 * Probe all raw InCommunicateThru Layer-2/3 protocols in safe, fast order:
 * 1) ST25TB / SR176 (0x06 0x00) -> 2) PicoPass 14B (0x0A/0x0C) -> 3) ASK CTS (0x40)
 * -> 4) Innovatron B' (APGEN) -> 5) Kovio NFC Barcode (raw Type-A carrier stream).
 */
export async function autoProbeThruTag(drv) {
  const probes = [
    () => readSt25tbTag(drv),
    () => readPicopass14bTag(drv),
    () => readAskCtsTag(drv),
    () => readInnovatronBPrimeTag(drv),
    () => readKovioBarcodeTag(drv),
  ];
  for (const fn of probes) {
    try {
      const tag = await fn();
      if (tag) return tag;
    } catch {}
  }
  return null;
}

// ============================================================================
// Deterministic Mock Simulators for Raw InCommunicateThru Hardware Unit Tests
// ============================================================================

export class MockThruTarget {
  constructor(mode = 'st25tb', opts = {}) {
    this.mode = mode; // 'st25tb' | 'sr176' | 'cts512b' | 'picopass' | 'cryptorf' | 'b_prime' | 'kovio'
    this.regs = { [CIU_TX_MODE]: 0x80, [CIU_RX_MODE]: 0x80, [CIU_BIT_FRAMING]: 0x00 };
    this.chipId = 0x42;
    this.selected = false;

    if (mode === 'st25tb') {
      // UID MSB..LSB: D0 02 18 AA 11 22 33 44 -> ST25TB512-AT (16 blocks)
      const msb = parseHex(opts.uidHex || 'D0 02 18 AA 11 22 33 44');
      this.uidLe = Uint8Array.from(msb).reverse();
      this.blocks4 = Array.from({ length: opts.blocks || 16 }, () => new Uint8Array([0xFF, 0xFF, 0xFF, 0xFF]));
      this.sysOtp = parseHex(opts.sysOtpHex || 'FF FF FF FF');
    } else if (mode === 'sr176') {
      const uidMsb = parseHex(opts.uidHex || 'E0 02 99 11 22 33 44 55');
      const uidLe = Uint8Array.from(uidMsb).reverse();
      this.blocks2 = Array.from({ length: 16 }, () => new Uint8Array([0xFF, 0xFF]));
      for (let i = 0; i < 4; i++) this.blocks2[i] = uidLe.slice(i * 2, (i + 1) * 2);
      this.blocks2[15] = new Uint8Array([0x42, opts.lockByte ?? 0x00]);
    } else if (mode === 'cts512b') {
      this.words = new Uint8Array(64);
      this.words.set(parseHex('C7 50 12 34 56 78 00 0A'), 0);
    } else if (mode === 'picopass') {
      this.csn = parseHex(opts.csnHex || '6D C2 5B 15 FE FF 12 E0');
      this.blocks8 = Array.from({ length: 16 }, () => new Uint8Array(8).fill(0xFF));
      this.blocks8[0] = this.csn;
      this.blocks8[1] = parseHex('0F FF FF FF 7F 1F FF 3C'); // appLimit = 16, unlocked
      this.blocks8[2] = parseHex('FF FF FF FF 05 FE FF FF');
      this.blocks8[7] = parseHex('78 36 02 A2 28 30 10 E8');
    } else if (mode === 'cryptorf') {
      this.pupi = parseHex('50 23 45 67');
      this.activeZone = 0;
      this.userZones = Array.from({ length: 4 }, (_, z) => {
        const b = new Uint8Array(64);
        b[0] = 0xC0 + z;
        return b;
      });
      this.sysZone = parseHex('43 52 46 04 00 FF FF FF 00 00 00 00 5A A5 01 00');
    } else if (mode === 'b_prime') {
      this.pupi = parseHex('1F A2 B3 C4');
      this.envRec = parseHex('24 10 02 50 01 02 03 04 05 06 07 08 00 00 00 00');
      this.ev1Rec = parseHex('16 01 20 26 12 11 00 05 00 0A 00 01 00 00 00 00');
    } else if (mode === 'kovio') {
      this.kovioBytes = buildKovioBarcodeBinary({
        url: opts.url || 'https://field532.dev',
        mfgId: opts.mfgId ?? 0x37,
        bitSize: opts.bitSize || 128,
      });
    }
  }

  createMockDriver() {
    const self = this;
    return {
      connected: true,
      rfFieldOn: true,
      log: { add() {} },
      async setRfField(on) { self.rfFieldOn = on; },
      async setMaxRetries() {},
      async readRegister(addrs) {
        const out = {};
        for (const a of addrs) out[a] = self.regs[a] ?? 0x00;
        return out;
      },
      async writeRegister(pairs) {
        for (const [a, v] of pairs) self.regs[a] = v & 0xFF;
      },
      async inListPassiveTarget(_maxTg, brTy) {
        if (self.mode === 'cryptorf' && brTy === 0x03) {
          const atqb = concatBytes(new Uint8Array([0x50]), self.pupi, new Uint8Array([0x00, 0x00, 0x00, 0x00, 0x00, 0x71, 0x71]));
          return [{ tg: 1, protocol: 'ISO14443-B', uid: self.pupi, atqb, attrib: new Uint8Array(0) }];
        }
        return [];
      },
      async inDataExchange(_tg, cmd) {
        if (self.mode === 'cryptorf') return self._handleCryptoRf(cmd);
        return { status: 0x01, data: new Uint8Array(0) };
      },
      async inCommunicateThru(cmd) {
        return self._handleThru(cmd);
      },
    };
  }

  _handleCryptoRf(cmd) {
    if (cmd[0] === 0xB6) return { status: 0, data: this.sysZone };
    if (cmd[0] === 0xB4) { this.activeZone = cmd[1] & 0x03; return { status: 0, data: new Uint8Array([0x90, 0x00]) }; }
    if (cmd[0] === 0xB2) {
      const off = cmd[2] || 0;
      const len = cmd[3] || 16;
      return { status: 0, data: this.userZones[this.activeZone].slice(off, off + len) };
    }
    if (cmd[0] === 0xB0) {
      const off = cmd[2] || 0;
      const len = cmd[3] || 0;
      this.userZones[this.activeZone].set(cmd.slice(4, 4 + len), off);
      return { status: 0, data: new Uint8Array([0x90, 0x00]) };
    }
    return { status: 1, data: new Uint8Array(0) };
  }

  _handleThru(cmd) {
    if (!cmd || !cmd.length) return { status: 1, data: new Uint8Array(0) };
    const isTypeB = (this.regs[CIU_TX_MODE] & 0x03) === 0x03;

    if (this.mode === 'kovio' && !isTypeB && (this.regs[CIU_RX_MODE] & 0x80) === 0) {
      return { status: 0, data: new Uint8Array(this.kovioBytes) };
    }
    if (!isTypeB) return { status: 1, data: new Uint8Array(0) };

    if (this.mode === 'st25tb') {
      if (cmd[0] === 0x06) return { status: 0, data: new Uint8Array([this.chipId]) };
      if (cmd[0] === 0x0E && cmd[1] === this.chipId) { this.selected = true; return { status: 0, data: new Uint8Array([this.chipId]) }; }
      if (!this.selected) return { status: 1, data: new Uint8Array(0) };
      if (cmd[0] === 0x0B) return { status: 0, data: this.uidLe };
      if (cmd[0] === 0x08) {
        const a = cmd[1];
        if (a === 0xFF) return { status: 0, data: new Uint8Array(this.sysOtp) };
        if (a < this.blocks4.length) return { status: 0, data: new Uint8Array(this.blocks4[a]) };
        return { status: 1, data: new Uint8Array(0) };
      }
      if (cmd[0] === 0x09 && cmd.length >= 6) {
        const a = cmd[1];
        if (a === 0xFF) this.sysOtp = cmd.slice(2, 6);
        else if (a < this.blocks4.length) this.blocks4[a] = cmd.slice(2, 6);
        return { status: 0x01, data: new Uint8Array(0) }; // Timeout expected on real ST25TB WRITE_BLOCK
      }
      if (cmd[0] === 0x0F) { this.selected = false; return { status: 0x01, data: new Uint8Array(0) }; }
    }

    if (this.mode === 'sr176') {
      if (cmd[0] === 0x06) return { status: 0, data: new Uint8Array([this.chipId]) };
      if (cmd[0] === 0x0E && cmd[1] === this.chipId) { this.selected = true; return { status: 0, data: new Uint8Array([this.chipId]) }; }
      if (!this.selected) return { status: 1, data: new Uint8Array(0) };
      if (cmd[0] === 0x08 && cmd[1] < 16) return { status: 0, data: new Uint8Array(this.blocks2[cmd[1]]) };
      if (cmd[0] === 0x09 && cmd.length >= 4 && cmd[1] >= 4 && cmd[1] < 16) {
        this.blocks2[cmd[1]] = cmd.slice(2, 4);
        return { status: 0x01, data: new Uint8Array(0) };
      }
    }

    if (this.mode === 'cts512b') {
      if (cmd[0] === 0x40) return { status: 0, data: new Uint8Array([0x51, 0x02, 0x00, 0x00]) };
      if (cmd[0] === 0x60) {
        const w = cmd[1];
        return { status: 0, data: this.words.slice(w * 2, w * 2 + 8) };
      }
      if (cmd[0] === 0xA0 && cmd.length >= 6) {
        const w = cmd[1];
        if (((cmd[2] ^ cmd[4]) & 0xFF) === 0xFF && ((cmd[3] ^ cmd[5]) & 0xFF) === 0xFF) {
          this.words[w * 2] = cmd[2];
          this.words[w * 2 + 1] = cmd[3];
        }
        return { status: 0, data: new Uint8Array([0x0A]) };
      }
    }

    if (this.mode === 'picopass') {
      if (cmd[0] === 0x0A) return { status: 0, data: new Uint8Array([0x0A]) };
      if (cmd[0] === 0x0C && cmd.length === 1) return { status: 0, data: this.csn };
      if (cmd[0] === 0x81) return { status: 0, data: this.csn };
      if (cmd[0] === 0x88) return { status: 0, data: new Uint8Array(this.blocks8[2]) };
      if (cmd[0] === 0x05) return { status: 0, data: new Uint8Array([0xAA, 0xBB, 0xCC, 0xDD]) };
      if (cmd[0] === 0x0C && cmd.length >= 2 && cmd[1] < this.blocks8.length) {
        return { status: 0, data: new Uint8Array(this.blocks8[cmd[1]]) };
      }
      if (cmd[0] === 0x87 && cmd.length >= 10 && cmd[1] >= 2 && cmd[1] < this.blocks8.length) {
        this.blocks8[cmd[1]] = cmd.slice(2, 10);
        return { status: 0, data: new Uint8Array(this.blocks8[cmd[1]]) };
      }
    }

    if (this.mode === 'b_prime') {
      if (cmd[0] === 0x01 && cmd[1] === 0x0F) {
        return { status: 0, data: concatBytes(new Uint8Array([0x07, 0x45, 0x02]), this.pupi) };
      }
      if (cmd[0] === 0x01 && cmd.length >= 11 && cmd[7] === 0xB2) {
        const p2 = cmd[9];
        if (p2 === 0x3C) return { status: 0, data: concatBytes(new Uint8Array([0x01]), this.pupi, new Uint8Array([cmd[5]]), this.envRec, new Uint8Array([0x90, 0x00])) };
        if (p2 === 0x44) return { status: 0, data: concatBytes(new Uint8Array([0x01]), this.pupi, new Uint8Array([cmd[5]]), this.ev1Rec, new Uint8Array([0x90, 0x00])) };
        return { status: 0, data: concatBytes(new Uint8Array([0x01]), this.pupi, new Uint8Array([cmd[5]]), new Uint8Array([0x6A, 0x83])) };
      }
    }

    if (this.mode === 'cryptorf') return this._handleCryptoRf(cmd);
    return { status: 1, data: new Uint8Array(0) };
  }
}
