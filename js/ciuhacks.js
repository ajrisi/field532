// PN532 Low-Level CIU Register Utilities & Power Tricks
// - RF Receiver Gain Boost (CIU_RFCfg 0x6316, 18 dB to 48 dB)
// - Gen1a Magic MIFARE Classic 7-bit Backdoor Unlock (0x40 / 0x43 via CIU_TxMode/RxMode/BitFraming)
// - Gen2 (CUID) Magic Block 0 Writer with Auto-Calculated BCC
// - Raw Unframed ISO 14443-A Transceiver (custom TxCRC/RxCRC/TxLastBits)
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import {
  MIFARE_CMD_AUTH_A, MIFARE_CMD_READ, MIFARE_CMD_WRITE_16,
  fmtHex, parseHex, concatBytes, errorName,
} from './constants.js';
import { PN532Error } from './pn532.js';
import { decodeMifareAccessBits } from './mifare_tools.js';

export const CIU_TX_MODE = 0x6302;
export const CIU_RX_MODE = 0x6303;
export const CIU_RF_CFG = 0x6316;
export const CIU_BIT_FRAMING = 0x633D;

export const RF_GAIN_LEVELS = [
  { code: 0x00, label: '18 dB (Min)' },
  { code: 0x10, label: '23 dB' },
  { code: 0x20, label: '18 dB (Alt)' },
  { code: 0x30, label: '23 dB (Alt)' },
  { code: 0x40, label: '33 dB (Default)' },
  { code: 0x50, label: '38 dB' },
  { code: 0x60, label: '43 dB (High)' },
  { code: 0x70, label: '48 dB (Max Boost)' },
];

export async function getRfGain(drv) {
  const r = await drv.readRegister([CIU_RF_CFG]);
  const val = r[CIU_RF_CFG] ?? 0x40;
  const code = val & 0x70;
  const found = RF_GAIN_LEVELS.find((g) => g.code === code) || { code, label: `0x${code.toString(16)}` };
  return { raw: val, code, label: found.label };
}

export async function setRfGain(drv, gainCode) {
  const code = gainCode & 0x70;
  const cur = await drv.readRegister([CIU_RF_CFG]);
  const next = ((cur[CIU_RF_CFG] ?? 0x48) & 0x8F) | code;
  await drv.writeRegister([[CIU_RF_CFG, next]]);
  const found = RF_GAIN_LEVELS.find((g) => g.code === code) || { code, label: `0x${code.toString(16)}` };
  drv.log.add(`CIU RF Receiver Gain set to ${found.label} (0x6316 = 0x${next.toString(16).toUpperCase()})`, {
    level: 'info', category: 'pn532',
  });
  return { raw: next, code, label: found.label };
}

/**
 * Construct a valid 16-byte MIFARE Classic Block 0 with auto-calculated BCC checksum.
 */
export function buildBlock0(uidHex, sakHex = '08', atqaHex = '0400') {
  const uid = parseHex(uidHex);
  if (uid.length !== 4) throw new Error('MIFARE Classic Block 0 requires a 4-byte UID (8 hex chars)');
  if (uid[0] === 0x88) throw new Error('UID byte 0 cannot be 0x88 (ISO 14443-3 Cascade Tag) - would brick Gen2 CUID anti-collision');
  const sak = parseHex(sakHex);
  const atqa = parseHex(atqaHex);
  if (sak.length !== 1) throw new Error('SAK must be 1 byte (2 hex chars, e.g. 08)');
  if (sak[0] & 0x04) throw new Error('SAK bit 2 (0x04 Cascade Incomplete) cannot be set on a 4-byte UID - would brick Gen2 CUID');
  if (atqa.length !== 2) throw new Error('ATQA must be 2 bytes (4 hex chars, e.g. 0400)');
  if (atqa[0] === 0x00 && atqa[1] === 0x00) throw new Error('ATQA cannot be 00 00 - would brick Gen2 CUID anti-collision');
  const bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3];
  const mfg = new Uint8Array([0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69]);
  return concatBytes(uid, new Uint8Array([bcc, sak[0]]), atqa, mfg);
}

/**
 * Send a raw ISO 14443-A frame via InCommunicateThru with explicit CIU TxCRC, RxCRC, and TxLastBits (1-8).
 */
export async function sendRawIso14443A(drv, dataHex, { txCrc = true, rxCrc = true, txLastBits = 8 } = {}) {
  const payload = parseHex(dataHex);
  if (!payload.length) throw new Error('Frame hex cannot be empty');
  const saved = await drv.readRegister([CIU_TX_MODE, CIU_RX_MODE, CIU_BIT_FRAMING]);
  const origTx = saved[CIU_TX_MODE] ?? 0x80;
  const origRx = saved[CIU_RX_MODE] ?? 0x80;
  const origBf = saved[CIU_BIT_FRAMING] ?? 0x00;

  try {
    const nextTx = txCrc ? (origTx | 0x80) : (origTx & 0x7F);
    const nextRx = rxCrc ? (origRx | 0x80) : (origRx & 0x7F);
    const nextBf = (origBf & 0xF8) | (txLastBits & 0x07);
    await drv.writeRegister([
      [CIU_TX_MODE, nextTx],
      [CIU_RX_MODE, nextRx],
      [CIU_BIT_FRAMING, nextBf],
    ]);
    const res = await drv.inCommunicateThru(payload, 1000);
    return { status: res.status, statusText: errorName(res.status), data: res.data, dataHex: fmtHex(res.data) };
  } finally {
    await drv.writeRegister([
      [CIU_TX_MODE, origTx],
      [CIU_RX_MODE, origRx],
      [CIU_BIT_FRAMING, origBf],
    ]).catch(() => {});
  }
}

/**
 * Unlock a Gen1a "Magic" MIFARE Classic card using the 7-bit 0x40 + 8-bit 0x43 backdoor via CIU registers.
 */
export async function unlockGen1aMagic(drv) {
  await drv.setRfField(true);
  const saved = await drv.readRegister([CIU_TX_MODE, CIU_RX_MODE, CIU_BIT_FRAMING]);
  const origTx = saved[CIU_TX_MODE] ?? 0x80;
  const origRx = saved[CIU_RX_MODE] ?? 0x80;
  const origBf = saved[CIU_BIT_FRAMING] ?? 0x00;

  const restoreAndWake = async () => {
    await drv.writeRegister([[CIU_TX_MODE, origTx], [CIU_RX_MODE, origRx], [CIU_BIT_FRAMING, origBf]]).catch(() => {});
    // HLTA (0x50 0x00) leaves non-Gen1a cards in ISO 14443-A HALT state; cycle RF briefly to wake back to IDLE
    await drv.setRfField(false).catch(() => {});
    await new Promise((r) => setTimeout(r, 15));
    await drv.setRfField(true).catch(() => {});
  };

  try {
    // 1. Send HLTA (0x50 0x00) with TxCRC enabled, RxCRC disabled
    await drv.writeRegister([[CIU_TX_MODE, origTx | 0x80], [CIU_RX_MODE, origRx & 0x7F], [CIU_BIT_FRAMING, 0x00]]);
    await drv.inCommunicateThru(new Uint8Array([0x50, 0x00]), 300).catch(() => {});

    // 2. Disable TxCRC & RxCRC, set TxLastBits = 7, send 7-bit 0x40
    await drv.writeRegister([[CIU_TX_MODE, origTx & 0x7F], [CIU_RX_MODE, origRx & 0x7F], [CIU_BIT_FRAMING, 0x07]]);
    const r1 = await drv.inCommunicateThru(new Uint8Array([0x40]), 500);
    if (!r1.data.length || (r1.data[0] & 0x0F) !== 0x0A) {
      await restoreAndWake();
      return { unlocked: false, reason: `Card did not ACK 0x40 (status=0x${r1.status.toString(16)}, rx=${fmtHex(r1.data)})` };
    }

    // 3. Switch to 8-bit framing, send 0x43
    await drv.writeRegister([[CIU_BIT_FRAMING, 0x00]]);
    const r2 = await drv.inCommunicateThru(new Uint8Array([0x43]), 500);
    if (!r2.data.length || (r2.data[0] & 0x0F) !== 0x0A) {
      await restoreAndWake();
      return { unlocked: false, reason: `Card did not ACK 0x43 (rx=${fmtHex(r2.data)})` };
    }

    // 4. Re-enable CRC for subsequent raw block writes
    await drv.writeRegister([[CIU_TX_MODE, origTx | 0x80], [CIU_RX_MODE, origRx | 0x80], [CIU_BIT_FRAMING, 0x00]]);
    drv.log.add('Gen1a Magic Card backdoor unlocked (0x40 + 0x43 ACK 0x0A)', { level: 'tag', category: 'tag' });
    return { unlocked: true, reason: 'Gen1a backdoor ACKed (0x0A)', restore: restoreAndWake };
  } catch (e) {
    await restoreAndWake();
    throw e;
  }
}

/**
 * Write a new 4-byte UID (+ auto-calculated BCC, SAK, ATQA) to Block 0 of a Gen1a or Gen2 (CUID) Magic Card.
 */
export function buildGen4Block0(uidHex, sakHex = '08', atqaHex = '0400') {
  const uid = parseHex(uidHex);
  if (uid.length === 4) return buildBlock0(uidHex, sakHex, atqaHex);
  if (uid.length !== 7) throw new Error('Gen4 GTU Magic Card UID must be 4 bytes (8 hex) or 7 bytes (14 hex)');
  const sak = parseHex(sakHex);
  const atqa = parseHex(atqaHex);
  if (sak.length !== 1 || atqa.length !== 2) throw new Error('SAK must be 1 byte and ATQA must be 2 bytes');
  // 7-byte UID MIFARE Block 0 layout: UID[0..6] (7B) + SAK(1B) + ATQA(2B) + Mfg(6B)
  const mfg = new Uint8Array([0x62, 0x63, 0x64, 0x65, 0x66, 0x67]);
  return concatBytes(uid, sak, atqa, mfg);
}

/**
 * Non-destructively probe a MIFARE card to detect Gen4 GTU (CF <pwd> 33), Gen3 APDU (30 00 without Crypto1), or Gen1a (0x40/0x43).
 */
export async function probeMagicCardCapabilities(drv, { gen4PasswordHex = '00000000' } = {}) {
  const pwd = parseHex(gen4PasswordHex || '00000000');
  if (pwd.length !== 4) throw new Error('Gen4 GTU password must be 4 bytes (8 hex chars)');
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 800).catch(() => []);
  if (targets.length) {
    const t = targets[0];
    // 1. Test Gen4 GTU GetConfig / Revision: CF <pwd4> 33
    const g4Cmd = concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0x33]));
    const r4 = await drv.inDataExchange(t.tg, g4Cmd, 400).catch(() => ({ status: 1, data: new Uint8Array(0) }));
    if (r4.status === 0 && r4.data.length >= 2 && (r4.data[0] === 0x00 || (r4.data[r4.data.length - 2] === 0x90 && r4.data[r4.data.length - 1] === 0x00))) {
      return {
        detectedGen: 'gen4',
        detected: 'gen4',
        label: 'Magic Gen4 GTU (Ultimate Magic Card)',
        detail: 'Magic Gen4 GTU (Ultimate Magic Card)',
        uid: fmtHex(t.uid),
        configHex: fmtHex(r4.data),
      };
    }
    // 2. Test Gen3 Direct APDU / Unauthenticated Block 0 Read (90 F0 CC CC 00 or 30 00 without Crypto1)
    const r3 = await drv.inDataExchange(t.tg, new Uint8Array([0x90, 0xF0, 0xCC, 0xCC, 0x00]), 350).catch(() => ({ status: 1, data: new Uint8Array(0) }));
    if (r3.status === 0 && r3.data.length >= 16) {
      return {
        detectedGen: 'gen3',
        detected: 'gen3',
        label: 'Magic Gen3 (APDU 90F0CCCC Direct Clone Card)',
        detail: 'Magic Gen3 (APDU 90F0CCCC Direct Clone Card)',
        uid: fmtHex(t.uid),
        block0Hex: fmtHex(r3.data.slice(0, 16)),
      };
    }
  }
  // 3. Test Gen1a 7-bit 0x40 + 0x43 backdoor
  const g1 = await unlockGen1aMagic(drv).catch(() => ({ unlocked: false }));
  if (g1.unlocked) {
    if (g1.restore) await g1.restore();
    return {
      detectedGen: 'gen1a',
      detected: 'gen1a',
      label: 'Magic Gen1a (7-bit 0x40 + 0x43 Backdoor)',
      detail: 'Magic Gen1a (7-bit 0x40 + 0x43 Backdoor)',
      uid: targets[0] ? fmtHex(targets[0].uid) : '',
    };
  }
  return {
    detectedGen: 'gen2_or_standard',
    detected: 'gen2_or_standard',
    label: 'Standard MIFARE Classic or Gen2 (CUID / FUID)',
    detail: 'Standard MIFARE Classic or Gen2 (CUID / FUID)',
    uid: targets[0] ? fmtHex(targets[0].uid) : '',
  };
}

export async function writeMagicUid(drv, {
  mode = 'gen2',
  uidHex,
  sakHex = '08',
  atqaHex = '0400',
  keyHex = 'FFFFFFFFFFFF',
  gen4PasswordHex = '00000000',
  rawBlock0Hex = '',
} = {}) {
  const block0 = rawBlock0Hex ? parseHex(rawBlock0Hex) : (mode === 'gen4' ? buildGen4Block0(uidHex, sakHex, atqaHex) : buildBlock0(uidHex, sakHex, atqaHex));

  if (mode === 'gen3') {
    const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1200);
    if (!targets.length) throw new PN532Error('No Gen3 Magic Card detected');
    const t = targets[0];
    const apdu = concatBytes(new Uint8Array([0x90, 0xF0, 0xCC, 0xCC, 0x10]), block0);
    let wr = await drv.inDataExchange(t.tg, apdu, 600).catch(() => ({ status: 1, data: new Uint8Array(0) }));
    if (wr.status !== 0) {
      wr = await drv.inCommunicateThru(apdu, 600);
    }
    const okSw = wr.status === 0 && (
      !wr.data.length
      || wr.data[0] === 0x0A
      || (wr.data.length >= 2 && wr.data[wr.data.length - 2] === 0x90 && wr.data[wr.data.length - 1] === 0x00)
    );
    if (!okSw) throw new PN532Error(`Gen3 APDU (90 F0 CC CC 10) Block 0 write rejected`);
    drv.log.add(`Wrote Gen3 APDU Magic Block 0 (UID=${fmtHex(block0.slice(0, 4))})`, { level: 'warn', category: 'tag', tx: block0 });
    return {
      mode: 'gen3',
      uid: fmtHex(block0.slice(0, 4)),
      bcc: `0x${block0[4].toString(16).toUpperCase().padStart(2, '0')}`,
      block0Hex: fmtHex(block0),
    };
  }

  if (mode === 'gen4') {
    const pwd = parseHex(gen4PasswordHex || '00000000');
    if (pwd.length !== 4) throw new Error('Gen4 GTU password must be 4 bytes (8 hex chars)');
    const uidRaw = uidHex ? parseHex(uidHex) : block0.slice(0, 4);
    const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1200);
    if (!targets.length) throw new PN532Error('No Gen4 GTU Magic Card detected');
    const t = targets[0];
    // Configure UID length (CF <pwd4> 6A <0x00=4B, 0x01=7B>) then write Block 0 (CF <pwd4> CD 00 <16B>)
    const uidLenCode = uidRaw.length === 7 ? 0x01 : 0x00;
    await drv.inDataExchange(t.tg, concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0x6A, uidLenCode])), 500).catch(() => {});
    const cmd = concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0xCD, 0x00]), block0);
    const wr = await drv.inDataExchange(t.tg, cmd, 600);
    const okG4 = wr.status === 0 && (
      !wr.data.length
      || wr.data[0] === 0x00
      || (wr.data.length >= 2 && wr.data[wr.data.length - 2] === 0x90 && wr.data[wr.data.length - 1] === 0x00)
    );
    if (!okG4) throw new PN532Error('Gen4 GTU (CF <pwd> CD 00) Block 0 write rejected (check 4-byte Gen4 password)');
    drv.log.add(`Wrote Gen4 GTU Magic Block 0 (UID=${fmtHex(uidRaw)})`, { level: 'warn', category: 'tag', tx: block0 });
    return {
      mode: 'gen4',
      uid: fmtHex(uidRaw),
      bcc: uidRaw.length === 4 ? `0x${block0[4].toString(16).toUpperCase().padStart(2, '0')}` : '7B-Cascade',
      block0Hex: fmtHex(block0),
    };
  }

  if (mode === 'gen1a') {
    const ul = await unlockGen1aMagic(drv);
    if (!ul.unlocked) throw new PN532Error(`Gen1a unlock failed: ${ul.reason}`);
    try {
      // Send MIFARE Write (0xA0 0x00) then 16-byte Block 0 via InCommunicateThru
      const w1 = await drv.inCommunicateThru(new Uint8Array([MIFARE_CMD_WRITE_16, 0x00]), 500);
      if (w1.status !== 0 && (!w1.data.length || (w1.data[0] & 0x0F) !== 0x0A)) {
        throw new PN532Error(`Gen1a Block 0 write cmd rejected: ${errorName(w1.status)}`);
      }
      const w2 = await drv.inCommunicateThru(block0, 500);
      if (w2.status !== 0 && (!w2.data.length || (w2.data[0] & 0x0F) !== 0x0A)) {
        throw new PN532Error(`Gen1a Block 0 data write failed: ${errorName(w2.status)}`);
      }
      drv.log.add(`Wrote Gen1a Magic Block 0 (UID=${fmtHex(block0.slice(0, 4))}, BCC=0x${block0[4].toString(16).toUpperCase()})`, {
        level: 'warn', category: 'tag', tx: block0,
      });
      return { mode: 'gen1a', uid: fmtHex(block0.slice(0, 4)), bcc: `0x${block0[4].toString(16).toUpperCase().padStart(2, '0')}`, block0Hex: fmtHex(block0) };
    } finally {
      if (ul.restore) await ul.restore();
    }
  }

  // Gen2 (CUID): Standard MIFARE Auth A on Block 0 + 16-byte Write (0xA0)
  const key = parseHex(keyHex);
  if (key.length !== 6) throw new Error('Gen2 Auth key must be 6 bytes (12 hex chars)');
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
  if (!targets.length) throw new PN532Error('No Gen2 Magic Card detected');
  const t = targets[0];
  const uid4 = t.uid.length >= 4 ? t.uid.slice(-4) : concatBytes(t.uid, new Uint8Array(4 - t.uid.length));
  const auth = await drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_AUTH_A, 0x00]), key, uid4));
  if (auth.status !== 0) throw new PN532Error(`Gen2 Block 0 Auth A failed: ${errorName(auth.status)}`, auth.status);
  const wr = await drv.inDataExchange(t.tg, concatBytes(new Uint8Array([MIFARE_CMD_WRITE_16, 0x00]), block0));
  if (wr.status !== 0) throw new PN532Error(`Gen2 Block 0 write failed (is this a Gen2 CUID card?): ${errorName(wr.status)}`, wr.status);
  drv.log.add(`Wrote Gen2 CUID Block 0 (UID=${fmtHex(block0.slice(0, 4))}, BCC=0x${block0[4].toString(16).toUpperCase()})`, {
    level: 'warn', category: 'tag', tx: block0,
  });
  return { mode: 'gen2', uid: fmtHex(block0.slice(0, 4)), bcc: `0x${block0[4].toString(16).toUpperCase().padStart(2, '0')}`, block0Hex: fmtHex(block0) };
}

/**
 * Dump all 64 blocks (1024 bytes) of a Gen1a Magic MIFARE Classic 1K card via the 7-bit 0x40/0x43 backdoor
 * without needing any sector authentication keys.
 */
export async function readGen1aBackdoorDump(drv) {
  const ul = await unlockGen1aMagic(drv);
  if (!ul.unlocked) throw new PN532Error(`Gen1a backdoor unlock failed: ${ul.reason}`);
  try {
    const out = new Uint8Array(64 * 16);
    for (let blk = 0; blk < 64; blk++) {
      const r = await drv.inCommunicateThru(new Uint8Array([MIFARE_CMD_READ, blk]), 500);
      if (r.status !== 0 || r.data.length < 16) {
        throw new PN532Error(`Gen1a backdoor read failed at block ${blk}: ${errorName(r.status)}`, r.status);
      }
      out.set(r.data.slice(0, 16), blk * 16);
    }
    drv.log.add('Dumped 64 blocks (1024B) via Gen1a Magic backdoor', { level: 'tag', category: 'tag' });
    return out;
  } finally {
    if (ul.restore) await ul.restore();
  }
}

/**
 * Write any 16-byte block on a Gen1a Magic card via the 7-bit 0x40/0x43 backdoor (bypasses sector keys).
 */
export async function writeGen1aBlock(drv, blockNum, dataHex) {
  const data = parseHex(dataHex);
  if (data.length !== 16) throw new Error('MIFARE Classic block must be exactly 16 bytes (32 hex chars)');
  const isTrailer = (blockNum < 128 && blockNum % 4 === 3) || (blockNum >= 128 && (blockNum - 128) % 16 === 15);
  if (isTrailer) {
    const decoded = decodeMifareAccessBits(data[6], data[7], data[8]);
    if (!decoded.valid) {
      throw new PN532Error(`Refusing to write invalid MIFARE access bits (${fmtHex(data.slice(6, 9))}) to trailer block ${blockNum} - inverted complement bits do not match`);
    }
  }
  const ul = await unlockGen1aMagic(drv);
  if (!ul.unlocked) throw new PN532Error(`Gen1a backdoor unlock failed: ${ul.reason}`);
  try {
    const w1 = await drv.inCommunicateThru(new Uint8Array([MIFARE_CMD_WRITE_16, blockNum & 0xFF]), 500);
    if (w1.status !== 0 && (!w1.data.length || (w1.data[0] & 0x0F) !== 0x0A)) {
      throw new PN532Error(`Gen1a block ${blockNum} write cmd rejected: ${errorName(w1.status)}`);
    }
    const w2 = await drv.inCommunicateThru(data, 500);
    if (w2.status !== 0 && (!w2.data.length || (w2.data[0] & 0x0F) !== 0x0A)) {
      throw new PN532Error(`Gen1a block ${blockNum} write data failed: ${errorName(w2.status)}`);
    }
    drv.log.add(`Wrote block ${blockNum} via Gen1a Magic backdoor`, { level: 'warn', category: 'tag', tx: data });
    return { block: blockNum, hex: fmtHex(data), mode: 'gen1a' };
  } finally {
    if (ul.restore) await ul.restore();
  }
}

/**
 * Dump all blocks (64 for 1K, 128 for 2K, 256 for 4K) of a Gen4 GTU Ultimate Magic Card via CF <pwd4> CE <blk>
 * without needing any MIFARE sector keys.
 */
export async function readGen4MagicDump(drv, { passwordHex = '00000000', totalBlocks = 64 } = {}) {
  const pwd = parseHex(passwordHex || '00000000');
  if (pwd.length !== 4) throw new Error('Gen4 GTU password must be 4 bytes (8 hex chars)');
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1200);
  if (!targets.length) throw new PN532Error('No Gen4 GTU Magic Card detected');
  const tg = targets[0].tg;
  const out = new Uint8Array(totalBlocks * 16);
  for (let blk = 0; blk < totalBlocks; blk++) {
    const cmd = concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0xCE, blk & 0xFF]));
    const r = await drv.inDataExchange(tg, cmd, 500);
    if (r.status !== 0 || r.data.length < 16) {
      throw new PN532Error(`Gen4 GTU read failed at block ${blk} (check Gen4 password)`);
    }
    // Gen4 returns either [0x00, ...16B] or [...16B, 0x90, 0x00] or raw 16B
    const slice = (r.data.length === 17 && r.data[0] === 0x00) ? r.data.slice(1, 17) : r.data.slice(0, 16);
    out.set(slice, blk * 16);
  }
  drv.log.add(`Dumped ${totalBlocks} blocks (${out.length}B) via Gen4 GTU password`, { level: 'tag', category: 'tag' });
  return out;
}

/**
 * Write any 16-byte block on a Gen4 GTU Ultimate Magic Card via CF <pwd4> CD <blk> <16B> (with C1/C2/C3 trailer guard).
 */
export async function writeGen4MagicBlock(drv, blockNum, dataHex, { passwordHex = '00000000' } = {}) {
  const pwd = parseHex(passwordHex || '00000000');
  if (pwd.length !== 4) throw new Error('Gen4 GTU password must be 4 bytes (8 hex chars)');
  const data = parseHex(dataHex);
  if (data.length !== 16) throw new Error('MIFARE Classic block must be 16 bytes (32 hex chars)');
  const isTrailer = (blockNum < 128 && blockNum % 4 === 3) || (blockNum >= 128 && (blockNum - 128) % 16 === 15);
  if (isTrailer) {
    const decoded = decodeMifareAccessBits(data[6], data[7], data[8]);
    if (!decoded.valid) {
      throw new PN532Error(`Refusing to write invalid MIFARE access bits (${fmtHex(data.slice(6, 9))}) to trailer block ${blockNum}`);
    }
  }
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1200);
  if (!targets.length) throw new PN532Error('No Gen4 GTU Magic Card detected');
  const cmd = concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0xCD, blockNum & 0xFF]), data);
  const r = await drv.inDataExchange(targets[0].tg, cmd, 500);
  const ok = r.status === 0 && (!r.data.length || r.data[0] === 0x00 || (r.data.length >= 2 && r.data[r.data.length - 2] === 0x90));
  if (!ok) throw new PN532Error(`Gen4 GTU block ${blockNum} write rejected`);
  drv.log.add(`Wrote block ${blockNum} via Gen4 GTU`, { level: 'warn', category: 'tag', tx: data });
  return { block: blockNum, hex: fmtHex(data), mode: 'gen4' };
}

/**
 * Configure Gen4 GTU shadow mode (0x00 = Standard, 0x01 = High-speed Pre-Restore, 0x02 = Read-Only Split) and UID length.
 */
export async function configureGen4Gtu(drv, { passwordHex = '00000000', uidLength = 4, shadowMode = 0 } = {}) {
  const pwd = parseHex(passwordHex || '00000000');
  if (pwd.length !== 4) throw new Error('Gen4 GTU password must be 4 bytes (8 hex chars)');
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1200);
  if (!targets.length) throw new PN532Error('No Gen4 GTU Magic Card detected');
  const tg = targets[0].tg;
  const uidCode = uidLength === 10 ? 0x02 : (uidLength === 7 ? 0x01 : 0x00);
  const r1 = await drv.inDataExchange(tg, concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0x6A, uidCode])), 500);
  if (r1.status !== 0) throw new PN532Error('Gen4 GTU UID-length configuration rejected');
  const r2 = await drv.inDataExchange(tg, concatBytes(new Uint8Array([0xCF]), pwd, new Uint8Array([0xFE, shadowMode & 0xFF])), 500);
  if (r2.status !== 0) throw new PN532Error('Gen4 GTU shadow-mode configuration rejected');
  drv.log.add(`Configured Gen4 GTU (UID=${uidLength}B, ShadowMode=${shadowMode})`, { level: 'warn', category: 'tag' });
  return { uidLength, shadowMode };
}
