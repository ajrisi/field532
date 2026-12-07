// Field532 Harmonic FM/AM Radio Transmitter & Receiver/Decoder
// Transmits ITU Morse Code and CRC-8 Framed Low-Speed OOK Data Packets on 13.56 MHz
// (and its RF harmonics: 27.12, 40.68, 54.24, 81.36, 94.92 MHz FM Broadcast, 108.48 MHz)
// and attempts passive reception/decoding using a PN532 with TX carrier OFF.
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, concatBytes, sleep } from './constants.js';
import { sampleExternalRfField, encodeMorse } from './labs.js';

export const FM_HARMONIC_BANDS = [
  { id: 'fm94', mhz: '94.920 MHz', harmonic: 7, note: '7th Harmonic - Standard FM Broadcast Band (tune any FM radio to 94.9 MHz)' },
  { id: 'ism13', mhz: '13.560 MHz', harmonic: 1, note: 'Fundamental - 13.56 MHz ISM / Shortwave AM (strongest near-field)' },
  { id: 'cb27', mhz: '27.120 MHz', harmonic: 2, note: '2nd Harmonic - 11m ISM / CB Band' },
  { id: 'vhf40', mhz: '40.680 MHz', harmonic: 3, note: '3rd Harmonic - VHF Low ISM' },
  { id: 'vhf81', mhz: '81.360 MHz', harmonic: 6, note: '6th Harmonic - VHF Mid Band' },
  { id: 'air108', mhz: '108.480 MHz', harmonic: 8, note: '8th Harmonic - Upper FM Edge / SDR' },
];

const REVERSE_MORSE = {
  '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F', '--.': 'G', '....': 'H',
  '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N', '---': 'O', '.--.': 'P',
  '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T', '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X',
  '-.--': 'Y', '--..': 'Z', '-----': '0', '.----': '1', '..---': '2', '...--': '3', '....-': '4',
  '.....': '5', '-....': '6', '--...': '7', '---..': '8', '----.': '9',
  '.-.-.-': '.', '--..--': ',', '..--..': '?', '-..-.': '/', '-....-': '-',
};

export function crc8Radio(bytes) {
  let crc = 0x00;
  for (const b of bytes) {
    crc ^= b;
    for (let i = 0; i < 8; i++) {
      crc = (crc & 0x80) ? (((crc << 1) ^ 0x07) & 0xFF) : ((crc << 1) & 0xFF);
    }
  }
  return crc & 0xFF;
}

/**
 * Build a framed low-speed OOK radio packet:
 * [Preamble 0xAA, Sync 0x53, Len, ...PayloadBytes, CRC-8(Len || Payload)]
 */
export function buildRadioPacket(text) {
  const payload = new TextEncoder().encode(String(text || '')).slice(0, 64);
  const body = concatBytes(new Uint8Array([payload.length]), payload);
  const crc = crc8Radio(body);
  const frame = concatBytes(new Uint8Array([0xAA, 0x53]), body, new Uint8Array([crc]));
  // Convert to bit array (MSB-first per byte) for OOK keying
  const bits = [];
  for (const b of frame) {
    for (let i = 7; i >= 0; i--) bits.push((b >> i) & 1);
  }
  return { frame, frameHex: fmtHex(frame), bits, crc };
}

/**
 * Scan a captured 0/1 bit stream for the [0xAA, 0x53] sync header (10101010 01010011),
 * extract Len + payload, and verify CRC-8.
 */
export function parseRadioPacketBits(bits) {
  const syncPat = [1, 0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 1, 0, 0, 1, 1]; // 0xAA 0x53
  const readByte = (arr, start) => {
    let v = 0;
    for (let i = 0; i < 8; i++) v = (v << 1) | (arr[start + i] ? 1 : 0);
    return v;
  };
  for (let i = 0; i + 32 <= bits.length; i++) {
    let match = true;
    for (let j = 0; j < 16; j++) {
      if ((bits[i + j] ? 1 : 0) !== syncPat[j]) { match = false; break; }
    }
    if (!match) continue;
    const len = readByte(bits, i + 16);
    if (len > 64 || i + (len + 4) * 8 > bits.length) continue;
    const payload = new Uint8Array(len);
    for (let k = 0; k < len; k++) payload[k] = readByte(bits, i + 24 + k * 8);
    const crcGot = readByte(bits, i + 24 + len * 8);
    const crcExp = crc8Radio(concatBytes(new Uint8Array([len]), payload));
    return {
      found: true,
      crcValid: crcGot === crcExp,
      crcGot: `0x${crcGot.toString(16).toUpperCase().padStart(2, '0')}`,
      crcExp: `0x${crcExp.toString(16).toUpperCase().padStart(2, '0')}`,
      payload,
      hex: fmtHex(payload),
      text: new TextDecoder('utf-8', { fatal: false }).decode(payload),
    };
  }
  return { found: false, crcValid: false, text: '', hex: '' };
}

/**
 * Decode an array of { on: boolean, ms: number } carrier duration runs into Morse + ASCII text.
 */
export function decodeMorseTimings(runs, dotMs = 80) {
  const dotDashCutoff = dotMs * 2.0;
  const letterGapMin = dotMs * 2.1;
  const wordGapMin = dotMs * 5.0;

  let morse = '';
  for (const r of runs) {
    if (r.on) {
      if (r.ms >= dotMs * 0.35) morse += (r.ms >= dotDashCutoff ? '-' : '.');
    } else {
      if (r.ms >= wordGapMin) morse += ' / ';
      else if (r.ms >= letterGapMin) morse += ' ';
    }
  }
  morse = morse.trim().replace(/\s+/g, ' ');
  const text = morse
    .split(' / ')
    .map((word) => word.split(' ').map((code) => REVERSE_MORSE[code] || (code ? '?' : '')).join(''))
    .join(' ')
    .trim();
  return { morse, text };
}

/**
 * Transmit a framed low-speed OOK data packet (0xAA 0x53 Len Payload CRC-8) on 13.56 MHz + harmonics.
 */
export async function transmitHarmonicPacket(drv, text, { bitMs = 50, shouldStop = () => false } = {}) {
  const pkt = buildRadioPacket(text);
  let cur = false;
  try {
    await drv.setRfField(false);
    for (const bit of pkt.bits) {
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
  drv.log.add(`Harmonic Packet TX: "${text}" (${pkt.frame.length}B, CRC=0x${pkt.crc.toString(16).toUpperCase()})`, { level: 'info', category: 'pn532', tx: pkt.frame });
  return { ...pkt, baud: Math.round(1000 / bitMs) };
}

/**
 * Passively listen on 13.56 MHz (TX RF OFF) and attempt to decode either a CRC-8 framed data packet
 * or ITU Morse code pulse timings.
 */
export async function receiveHarmonicData(drv, { mode = 'packet', bitMs = 50, listenMs = 4500, shouldStop = () => false } = {}) {
  const samples = [];
  const runs = [];
  try {
    await drv.setRfField(false);
    const deadline = Date.now() + listenMs;
    const pollStep = mode === 'packet' ? bitMs : Math.max(15, Math.floor(bitMs / 3));
    let lastState = null;
    let runStart = Date.now();
    let seenSignal = false;

    while (!shouldStop() && Date.now() < deadline) {
      const s = await sampleExternalRfField(drv);
      const on = Boolean(s.detected);
      const now = Date.now();
      if (on) seenSignal = true;
      if (seenSignal) samples.push(on ? 1 : 0);

      if (lastState === null) {
        lastState = on;
        runStart = now;
      } else if (on !== lastState) {
        if (seenSignal) runs.push({ on: lastState, ms: now - runStart });
        lastState = on;
        runStart = now;
      }
      await sleep(pollStep);
    }
    if (seenSignal && lastState !== null) {
      runs.push({ on: lastState, ms: Date.now() - runStart });
    }
  } finally {
    await drv.setRfField(true).catch(() => {});
  }

  if (mode === 'morse') {
    const dec = decodeMorseTimings(runs, bitMs);
    return { mode: 'morse', synced: runs.length > 0, runsCount: runs.length, ...dec };
  }
  const pkt = parseRadioPacketBits(samples);
  return { mode: 'packet', synced: samples.length > 0, bitCount: samples.length, ...pkt };
}

export { encodeMorse };
