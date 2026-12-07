// Field532 Layer 3 Labs: Creative & Benevolent PN532 Hardware Misuse
// 1. Passive 13.56 MHz RF Field Sniffer & Reader/Skimmer Detector
// 2. 13.56 MHz Low-Baud OOK Radio Data Terminal & ITU Morse Beacon
// 3. Inductive Proximity / Metal / Hand Radar (Diagnose 0x07 Impedance Sweep) & Presence Watchdog
// 4. Wireless Power & NFC LED Dimmer (CIU_CWGsP 0x6318, 64 levels)
// 5. Through-Glass NTAG I2C Plus 64-Byte SRAM Pass-Through Bridge
// 6. Zero-Arduino USB-to-GPIO Automation Rules
// 7. Certified Smartcard Hardware TRNG Entropy Harvester (DESFire 0xAA / Ultralight C 0x1A)
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, fmtHexCompact, parseHex, concatBytes, sleep, MIFARE_CMD_READ, MIFARE_CMD_UL_WRITE } from './constants.js';
import { PN532Error } from './pn532.js';

export const CIU_STATUS1 = 0x6307;
export const CIU_CW_GS_P = 0x6318; // P-driver CW conductance (0x00..0x3F)

// =============================================================================
// 1. PASSIVE 13.56 MHz RF FIELD SNIFFER
// =============================================================================

export async function sampleExternalRfField(drv) {
  if (drv.rfFieldOn) await drv.setRfField(false);
  const st = await drv.getGeneralStatus();
  let status1 = 0;
  try {
    const r = await drv.readRegister([CIU_STATUS1]);
    status1 = r[CIU_STATUS1] ?? 0;
  } catch {}
  const detected = Boolean(st.rfFieldPresent || (status1 & 0x01));
  return {
    detected,
    rfFieldPresent: Boolean(st.rfFieldPresent),
    status1Hex: `0x${status1.toString(16).toUpperCase().padStart(2, '0')}`,
    ts: Date.now(),
  };
}

// =============================================================================
// 2. 13.56 MHz OOK RADIO TERMINAL & ITU MORSE BEACON
// =============================================================================

const MORSE_TABLE = {
  A: '.-', B: '-...', C: '-.-.', D: '-..', E: '.', F: '..-.', G: '--.', H: '....',
  I: '..', J: '.---', K: '-.-', L: '.-..', M: '--', N: '-.', O: '---', P: '.--.',
  Q: '--.-', R: '.-.', S: '...', T: '-', U: '..-', V: '...-', W: '.--', X: '-..-',
  Y: '-.--', Z: '--..', '0': '-----', '1': '.----', '2': '..---', '3': '...--',
  '4': '....-', '5': '.....', '6': '-....', '7': '--...', '8': '---..', '9': '----.',
  '.': '.-.-.-', ',': '--..--', '?': '..--..', '/': '-..-.', '-': '-....-', ' ': ' ',
};

export function encodeMorse(text) {
  return String(text || '')
    .toUpperCase()
    .split('')
    .map((ch) => MORSE_TABLE[ch] || '')
    .filter(Boolean)
    .join(' ');
}

/**
 * Key the 13.56 MHz RF carrier ON/OFF to transmit ITU Morse code (OOK/CW).
 */
export async function transmitOokMorse(drv, text, { dotMs = 80, shouldStop = () => false } = {}) {
  const morse = encodeMorse(text);
  let transitions = 0;
  try {
    await drv.setRfField(false);
    for (const sym of morse) {
      if (shouldStop()) break;
      if (sym === '.') {
        await drv.setRfField(true); transitions++;
        await sleep(dotMs);
        await drv.setRfField(false); transitions++;
        await sleep(dotMs);
      } else if (sym === '-') {
        await drv.setRfField(true); transitions++;
        await sleep(dotMs * 3);
        await drv.setRfField(false); transitions++;
        await sleep(dotMs);
      } else if (sym === ' ') {
        await sleep(dotMs * 2);
      }
    }
  } finally {
    await drv.setRfField(false).catch(() => {});
  }
  drv.log.add(`13.56 MHz OOK Morse TX: "${text}" -> ${morse} (${transitions} edges)`, { level: 'info', category: 'pn532' });
  return { text, morse, transitions };
}

/**
 * Transmit raw ASCII/bytes over 13.56 MHz OOK (start bit 1, 8 data bits LSB-first, stop bit 0).
 */
export async function transmitOokData(drv, text, { bitMs = 40, shouldStop = () => false } = {}) {
  const bytes = new TextEncoder().encode(String(text || ''));
  const bits = [];
  for (const b of bytes) {
    bits.push(1); // Start bit (carrier ON)
    for (let i = 0; i < 8; i++) bits.push((b >> i) & 1);
    bits.push(0, 0); // 2 stop bits (carrier OFF)
  }
  let cur = false;
  try {
    await drv.setRfField(false);
    for (const bit of bits) {
      if (shouldStop()) break;
      const want = bit === 1;
      if (want !== cur) {
        await drv.setRfField(want);
        cur = want;
      }
      await sleep(bitMs);
    }
  } finally {
    await drv.setRfField(false).catch(() => {});
  }
  drv.log.add(`13.56 MHz OOK Data TX: ${bytes.length} byte(s) (${bits.length} bits @ ${Math.round(1000 / bitMs)} bps)`, { level: 'info', category: 'pn532' });
  return { bytes: bytes.length, bits: bits.length, baud: Math.round(1000 / bitMs) };
}

/**
 * Decode an array of 0/1 OOK bit samples (1 start bit + 8 LSB data bits + stop bit 0) into UTF-8 text.
 */
export function decodeOokBitStream(bits) {
  const out = [];
  let i = 0;
  while (i + 9 < bits.length) {
    if (bits[i] === 1) {
      let val = 0;
      for (let b = 0; b < 8; b++) {
        if (bits[i + 1 + b]) val |= (1 << b);
      }
      out.push(val);
      i += 11;
    } else {
      i++;
    }
  }
  const arr = new Uint8Array(out);
  return { bytes: arr, hex: fmtHex(arr), text: new TextDecoder('utf-8', { fatal: false }).decode(arr) };
}

// =============================================================================
// 3. INDUCTIVE PROXIMITY / METAL / HAND RADAR (Diagnose 0x07 Impedance Sweep)
// =============================================================================

export async function sweepAntennaImpedance(drv, baselineMatrix = null) {
  const matrix = [];
  let triggered = 0;
  for (let hi = 0; hi < 4; hi++) {
    for (let lo = 0; lo < 4; lo++) {
      const param = (hi << 6) | (lo << 4) | 0x03; // Enable both open & short threshold comparators
      const r = await drv.diagnose(0x07, new Uint8Array([param]), 1000);
      const code = r.length ? r[0] : 0xFF;
      const hit = code !== 0x00;
      if (hit) triggered++;
      matrix.push({ hi, lo, param, code, hit });
    }
  }
  let deltaCount = 0;
  if (baselineMatrix && baselineMatrix.length === 16) {
    for (let i = 0; i < 16; i++) {
      if (matrix[i].code !== baselineMatrix[i].code) deltaCount++;
    }
  }
  return {
    matrix,
    triggered,
    loadPct: Math.round((triggered / 16) * 100),
    deltaCount,
    proximityPct: baselineMatrix ? Math.round((deltaCount / 16) * 100) : Math.round((triggered / 16) * 100),
  };
}

// =============================================================================
// 4. WIRELESS POWER & NFC LED DIMMER (CIU_CWGsP 0x6318)
// =============================================================================

export async function getCwConductance(drv) {
  const r = await drv.readRegister([CIU_CW_GS_P]);
  const raw = r[CIU_CW_GS_P] ?? 0x3F;
  return { raw, level: raw & 0x3F, pct: Math.round(((raw & 0x3F) / 63) * 100) };
}

export async function setCwConductance(drv, level) {
  const clamped = Math.max(0, Math.min(63, Number(level) | 0));
  if (!drv.rfFieldOn) await drv.setRfField(true);
  await drv.writeRegister([[CIU_CW_GS_P, clamped]]);
  return { level: clamped, pct: Math.round((clamped / 63) * 100) };
}

// =============================================================================
// 5. THROUGH-GLASS NTAG I2C PLUS 64-BYTE SRAM PASS-THROUGH BRIDGE
// =============================================================================

export async function readNtagI2cSram(drv) {
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
  if (!targets.length) throw new PN532Error('No NTAG I2C Plus tag detected');
  const tg = targets[0].tg;
  const chunks = [];
  // SRAM pass-through buffer lives at pages 0xF0..0xFF (16 pages x 4 bytes = 64 bytes)
  for (let p = 0xF0; p <= 0xFF; p += 4) {
    const r = await drv.inDataExchange(tg, new Uint8Array([MIFARE_CMD_READ, p]));
    if (r.status !== 0 || r.data.length < 16) {
      throw new PN532Error(`SRAM read failed at page 0x${p.toString(16).toUpperCase()}`);
    }
    chunks.push(r.data.slice(0, 16));
  }
  const bytes = concatBytes(...chunks);
  return {
    bytes,
    hex: fmtHex(bytes),
    text: new TextDecoder('utf-8', { fatal: false }).decode(bytes).replace(/\0+$/, ''),
  };
}

export async function writeNtagI2cSram(drv, input, asHex = false) {
  const raw = asHex ? parseHex(input) : new TextEncoder().encode(String(input || ''));
  if (raw.length > 64) throw new Error('NTAG I2C Plus SRAM buffer is at most 64 bytes');
  const buf = new Uint8Array(64);
  buf.set(raw);
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
  if (!targets.length) throw new PN532Error('No NTAG I2C Plus tag detected');
  const tg = targets[0].tg;
  for (let i = 0; i < 16; i++) {
    const page = 0xF0 + i;
    const w = await drv.inDataExchange(tg, concatBytes(new Uint8Array([MIFARE_CMD_UL_WRITE, page]), buf.slice(i * 4, (i + 1) * 4)));
    if (w.status !== 0) throw new PN532Error(`SRAM write failed at page 0x${page.toString(16).toUpperCase()}`);
  }
  drv.log.add(`Wrote ${raw.length}B to NTAG I2C Plus 64B SRAM pass-through buffer`, { level: 'tag', category: 'tag', tx: buf });
  return { bytesWritten: raw.length, hex: fmtHex(buf) };
}

// =============================================================================
// 6. ZERO-ARDUINO USB-TO-GPIO AUTOMATION RULE EVALUATOR
// =============================================================================

export async function triggerGpioRule(drv, { pinBit = 2, action = 'pulse', pulseMs = 500 } = {}) {
  const mask = 1 << (pinBit & 0x07);
  const cur = await drv.readGPIO();
  if (action === 'high') {
    await drv.writeGPIO(cur.p3 | mask, null);
  } else if (action === 'low') {
    await drv.writeGPIO(cur.p3 & ~mask, null);
  } else if (action === 'toggle') {
    await drv.writeGPIO(cur.p3 ^ mask, null);
  } else {
    // pulse HIGH then restore
    await drv.writeGPIO(cur.p3 | mask, null);
    await sleep(Math.max(20, Math.min(5000, pulseMs)));
    await drv.writeGPIO(cur.p3 & ~mask, null);
  }
  const after = await drv.readGPIO();
  drv.log.add(`GPIO Automation: P3${pinBit} -> ${action}`, { level: 'info', category: 'pn532' });
  return { pinBit, action, p3: after.p3 };
}

// =============================================================================
// 7. CERTIFIED SMARTCARD HARDWARE TRNG ENTROPY HARVESTER
// =============================================================================

export function shannonEntropy(bytes) {
  if (!bytes.length) return 0;
  const counts = new Uint32Array(256);
  for (const b of bytes) counts[b]++;
  let h = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / bytes.length;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 1000) / 1000;
}

/**
 * Harvest hardware TRNG random challenges (RndB) from a DESFire / NTAG 424 DNA (0xAA)
 * or MIFARE Ultralight C (0x1A) card on the reader — no key required!
 */
export async function harvestCardEntropy(drv, numBytes = 32) {
  const targetLen = Math.max(8, Math.min(256, Number(numBytes) | 0));
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
  if (!targets.length) throw new PN532Error('Place a DESFire, NTAG 424 DNA, or Ultralight C card on the reader to harvest hardware TRNG entropy');
  const t = targets[0];
  const isIso4 = Boolean((t.sak ?? 0) & 0x20);
  const chunks = [];
  let collected = 0;
  let source = isIso4 ? 'DESFire/424 AES Auth (0xAA RndB)' : 'Ultralight C 3DES Auth (0x1A RndB)';

  while (collected < targetLen) {
    if (isIso4) {
      const r = await drv.inDataExchange(t.tg, new Uint8Array([0x90, 0xAA, 0x00, 0x00, 0x01, 0x00, 0x00]), 1200);
      if (r.status === 0 && r.data.length >= 18 && r.data[r.data.length - 2] === 0x91 && r.data[r.data.length - 1] === 0xAF) {
        const rndB = r.data.slice(0, 16);
        chunks.push(rndB);
        collected += rndB.length;
        // Abort auth cleanly so next 0xAA draws a fresh RndB
        await drv.inDataExchange(t.tg, new Uint8Array([0x90, 0x5A, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00]), 800).catch(() => {});
      } else {
        throw new PN532Error('Card did not return a DESFire 0xAA RndB hardware challenge');
      }
    } else {
      const r = await drv.inDataExchange(t.tg, new Uint8Array([0x1A, 0x00]), 1200);
      if (r.status === 0 && r.data.length >= 9 && r.data[0] === 0xAF) {
        const rndB = r.data.slice(1, 9);
        chunks.push(rndB);
        collected += rndB.length;
      } else {
        throw new PN532Error('Card did not return an Ultralight C 0x1A RndB hardware challenge');
      }
    }
  }

  const out = concatBytes(...chunks).slice(0, targetLen);
  let b64 = '';
  if (typeof btoa === 'function') {
    b64 = btoa(String.fromCharCode(...out));
  } else {
    b64 = Buffer.from(out).toString('base64');
  }
  const entropy = shannonEntropy(out);
  drv.log.add(`Harvested ${out.length}B hardware TRNG entropy from ${source} (H=${entropy} bits/B)`, { level: 'tag', category: 'tag' });
  return {
    source,
    uid: fmtHexCompact(t.uid),
    bytes: out,
    hex: fmtHex(out),
    base64: b64,
    shannonEntropy: entropy,
  };
}
