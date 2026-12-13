// Pluggable Serial Transports: Web Serial API, Python Bridge, and In-Memory Mock PN532

import {
  ACK_FRAME, NACK_FRAME, WAKEUP_SEQUENCE, TFI_HOST_TO_PN532, TFI_PN532_TO_HOST,
  CMD_DIAGNOSE, CMD_GET_FIRMWARE_VERSION, CMD_GET_GENERAL_STATUS,
  CMD_READ_REGISTER, CMD_WRITE_REGISTER, CMD_READ_GPIO, CMD_WRITE_GPIO,
  CMD_SET_SERIAL_BAUD_RATE, CMD_SET_PARAMETERS, CMD_SAM_CONFIGURATION, CMD_POWER_DOWN,
  CMD_RF_CONFIGURATION, CMD_IN_LIST_PASSIVE_TARGET, CMD_IN_AUTO_POLL,
  CMD_IN_DATA_EXCHANGE, CMD_IN_COMMUNICATE_THRU, CMD_IN_SELECT, CMD_IN_DESELECT, CMD_IN_RELEASE,
  CMD_TG_INIT_AS_TARGET, CMD_TG_GET_DATA, CMD_TG_SET_DATA, CMD_TG_GET_TARGET_STATUS,
  MIFARE_CMD_READ, MIFARE_CMD_UL_WRITE, NTAG_CMD_GET_VERSION, NTAG_CMD_FAST_READ,
  NTAG_CMD_PWD_AUTH, NTAG_CMD_READ_CNT, NTAG_CMD_READ_SIG,
  BOARD_PROFILES, detectBoardProfile,
  concatBytes, equalBytes, parseHex, fmtHexCompact, sleep,
} from './constants.js';
import { buildPn532Frame, parsePn532Frame } from './pn532.js';

// Base async byte-queue mixin
class BufferedTransport {
  constructor(label) {
    this.label = label;
    this.connected = false;
    this._buf = [];
    this._waiters = [];
  }

  _pushBytes(bytes) {
    for (let i = 0; i < bytes.length; i++) this._buf.push(bytes[i]);
    while (this._waiters.length && this._buf.length) {
      const resolve = this._waiters.shift();
      resolve();
    }
  }

  async flushInput() {
    this._buf.length = 0;
  }

  _cancelWaiters() {
    while (this._waiters.length) {
      const resolve = this._waiters.shift();
      resolve();
    }
  }

  async readByte(deadline) {
    if (this._buf.length) return this._buf.shift();
    const waitMs = deadline - Date.now();
    if (waitMs <= 0) return null;
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        const idx = this._waiters.indexOf(onData);
        if (idx !== -1) this._waiters.splice(idx, 1);
        resolve();
      }, waitMs);
      const onData = () => {
        clearTimeout(timer);
        resolve();
      };
      this._waiters.push(onData);
    });
    return this._buf.length ? this._buf.shift() : null;
  }

  async readExact(n, deadline) {
    const out = new Uint8Array(n);
    let got = 0;
    while (got < n && Date.now() < deadline) {
      const b = await this.readByte(deadline);
      if (b === null) break;
      out[got++] = b;
    }
    return got === n ? out : out.slice(0, got);
  }
}

// =============================================================================
// 1. WEB SERIAL TRANSPORT (Chrome / Edge / Brave - Zero Install!)
// =============================================================================

function formatTransportBoardLabel(prefix, profile, vid, pid, fallback = '') {
  const vp = vid ? `${vid}:${pid}` : fallback;
  if (profile && profile.isNulllab) return `${prefix} (NULLLAB CH343P${vp ? ' · ' + vp : ''})`;
  if (profile && profile.isTeyleten) return `${prefix} (Teyleten V2 CH340E${vp ? ' · ' + vp : ''})`;
  return vp ? `${prefix} (${vp})` : prefix;
}

export class WebSerialTransport extends BufferedTransport {
  constructor() {
    super('Web Serial');
    this._port = null;
    this._reader = null;
    this._writer = null;
    this._readLoopPromise = null;
    this.usbInfo = { vid: '', pid: '' };
    this.boardProfile = { ...BOARD_PROFILES.generic };
    this.baudRate = 115200;
    this.signals = { dataTerminalReady: false, requestToSend: false };
  }

  static isSupported() {
    return typeof navigator !== 'undefined' && 'serial' in navigator;
  }

  async setSignals({ dataTerminalReady = false, requestToSend = false } = {}) {
    this.signals = { dataTerminalReady: Boolean(dataTerminalReady), requestToSend: Boolean(requestToSend) };
    if (this._port && typeof this._port.setSignals === 'function') {
      try {
        await this._port.setSignals({
          dataTerminalReady: this.signals.dataTerminalReady,
          requestToSend: this.signals.requestToSend,
        });
      } catch {
        // Ignore virtual serial adapters that do not implement modem control lines
      }
    }
  }

  async pulseReset({ pulseMs = 25, bootMs = 45 } = {}) {
    if (!this._port) return false;
    await this.setSignals({ dataTerminalReady: false, requestToSend: true });
    await sleep(Math.max(5, Math.min(250, Number(pulseMs) || 25)));
    await this.setSignals({ dataTerminalReady: false, requestToSend: false });
    await sleep(Math.max(10, Math.min(300, Number(bootMs) || 45)));
    await this.flushInput();
    return true;
  }

  async open({ baudrate = 115200, port = null, settleMs = 30 } = {}) {
    if (!WebSerialTransport.isSupported()) {
      throw new Error('Web Serial API is not supported in this browser. On Android Chrome OTG, select WebUSB; on Safari/Firefox, use the local Python Bridge.');
    }
    const serialPort = port || await navigator.serial.requestPort();
    if (!serialPort) throw new Error('No serial port selected');
    this._port = serialPort;
    const info = typeof serialPort.getInfo === 'function' ? serialPort.getInfo() : {};
    const vid = info.usbVendorId ? info.usbVendorId.toString(16).toLowerCase().padStart(4, '0') : '';
    const pid = info.usbProductId ? info.usbProductId.toString(16).toLowerCase().padStart(4, '0') : '';
    this.usbInfo = { vid, pid };
    this.boardProfile = detectBoardProfile({ vid, pid });
    if (!serialPort.readable && !serialPort.writable) {
      await serialPort.open({ baudRate: baudrate, dataBits: 8, stopBits: 1, parity: 'none', flowControl: 'none' });
    }
    // De-assert DTR/RTS only on CH340/Teyleten boards (pin 5 RTS# -> RSTPD_N); keep CDC-ACM DTR active on NULLLAB CH343P
    if (this.boardProfile.isTeyleten || this.boardProfile.id === 'wch_ch340') {
      await this.setSignals({ dataTerminalReady: false, requestToSend: false });
    }
    this.baudRate = Number(baudrate) || 115200;
    this.label = formatTransportBoardLabel('Web Serial', this.boardProfile, vid, pid);
    this._writer = serialPort.writable.getWriter();
    this._reader = serialPort.readable.getReader();
    this.connected = true;
    this._readLoopPromise = this._pump();
    if (Number(settleMs) > 0) {
      await sleep(Math.min(250, Number(settleMs)));
      await this.flushInput();
    }
  }

  async _pump() {
    try {
      while (this.connected && this._reader) {
        const { value, done } = await this._reader.read();
        if (done) break;
        if (value && value.length) this._pushBytes(value);
      }
    } catch {
      // Closed or disconnected
    } finally {
      this.connected = false;
    }
  }

  async write(bytes) {
    if (!this.connected || !this._writer) throw new Error('Web Serial not connected');
    await this._writer.write(bytes);
  }

  async setBaudRate(baudrate) {
    if (!this._port) throw new Error('Web Serial port not open');
    const port = this._port;
    this.connected = false;
    try { if (this._reader) { await this._reader.cancel(); this._reader.releaseLock(); } } catch {}
    try { if (this._writer) { this._writer.releaseLock(); } } catch {}
    this._reader = null;
    this._writer = null;
    try { await port.close(); } catch {}
    await port.open({ baudRate: Number(baudrate), dataBits: 8, stopBits: 1, parity: 'none', flowControl: 'none' });
    if (this.boardProfile && (this.boardProfile.isTeyleten || this.boardProfile.id === 'wch_ch340')) {
      await this.setSignals({ dataTerminalReady: false, requestToSend: false });
    }
    this.baudRate = Number(baudrate);
    this._writer = port.writable.getWriter();
    this._reader = port.readable.getReader();
    this.connected = true;
    this._readLoopPromise = this._pump();
  }

  async close() {
    this.connected = false;
    try { if (this._reader) { await this._reader.cancel(); this._reader.releaseLock(); } } catch {}
    try { if (this._writer) { this._writer.releaseLock(); } } catch {}
    try { if (this._port) await this._port.close(); } catch {}
    this._reader = null;
    this._writer = null;
    this._port = null;
  }
}

// =============================================================================
// 1B. DIRECT WEBUSB TRANSPORT (Android Chrome OTG + Driverless Linux: WCH CH340E & NULLLAB CH343P)
// =============================================================================

export const WEBUSB_DEVICE_FILTERS = [
  { vendorId: 0x1A86, productId: 0x55D3 }, // NULLLAB PN532 V1.0 (WCH CH343P)
  { vendorId: 0x1A86, productId: 0x7523 }, // Teyleten Robot PN532 V2.0 (WCH CH340E / CH340G)
  { vendorId: 0x1A86, productId: 0x5523 }, // WCH CH341A
  { vendorId: 0x1A86, productId: 0x55D4 }, // WCH CH9102
  { vendorId: 0x1A86, productId: 0x55D2 }, // WCH CH342
  { vendorId: 0x10C4, productId: 0xEA60 }, // Silicon Labs CP2102 / CP2104 / CP2102N
  { vendorId: 0x10C4, productId: 0xEA70 }, // Silicon Labs CP2105 Dual UART
  { vendorId: 0x10C4, productId: 0xEA71 }, // Silicon Labs CP2108 Quad UART
  { vendorId: 0x0403, productId: 0x6001 }, // FTDI FT232R
  { vendorId: 0x0403, productId: 0x6010 }, // FTDI FT2232D/H
  { vendorId: 0x0403, productId: 0x6014 }, // FTDI FT232H
  { vendorId: 0x0403, productId: 0x6015 }, // FTDI FT231X / FT230X
  { vendorId: 0x067B, productId: 0x2303 }, // Prolific PL2303 / PL2303HX
  { vendorId: 0x067B, productId: 0x23A3 }, // Prolific PL2303GC
  { vendorId: 0x067B, productId: 0x23C3 }, // Prolific PL2303GT
  { vendorId: 0x072F, productId: 0x2200 }, // ACS ACR122U (PN532 over USB CCID)
  { vendorId: 0x072F, productId: 0x2214 }, // ACS ACR1222L (PN532 over USB CCID)
  { classCode: 0x02 },                     // Standard USB CDC-ACM serial bridges
  { classCode: 0x0B },                     // USB CCID smartcard readers (ACR122U)
];

/**
 * Compute exact WCH CH340 / CH340E / CH341A baud-rate registers (0x1312 & 0x0F2C) and clock error.
 * Fixes the legacy Linux ch341.c 921,600 bps rounding bug (+8.51% -> +0.16% via prescaler=7, factor=0xF300)
 * and rejects 1,288,000 bps where CH340E's 12 MHz integer divider yields 1,333,333 bps (+3.52% framing skew).
 */
export function computeCh340BaudRegisters(baudRate) {
  const target = Number(baudRate);
  if (!Number.isFinite(target) || target <= 0 || target > 2000000) {
    throw new Error(`Unsupported CH340 baud rate: ${baudRate}`);
  }

  let divisor;
  let factor;
  let actualBaud;

  if (target === 921600) {
    divisor = 7;
    factor = 0xF300; // 256 - 13 = 243 (0xF3) -> 12,000,000 / 13 = 923,076.9 bps (+0.16%)
    actualBaud = 12000000 / 13;
  } else if (target === 307200) {
    divisor = 7;
    factor = 0xD900; // 256 - 39 = 217 (0xD9) -> 12,000,000 / 39 = 307,692.3 bps (+0.16%)
    actualBaud = 12000000 / 39;
  } else {
    // Check 12 MHz direct prescaler (divisor=7, min count 8) vs BAUDBASE_FACTOR=1532620800
    const div12m = Math.round(12000000 / target);
    const err12m = (div12m >= 8 && div12m <= 255)
      ? Math.abs((12000000 / div12m - target) / target)
      : Infinity;

    const BAUDBASE_FACTOR = 1532620800;
    let f = Math.floor(BAUDBASE_FACTOR / target);
    let d = 3;
    while (f > 0xFFF0 && d > 0) {
      f >>= 3;
      d--;
    }
    if (f <= 0xFFF0) {
      const inv = 0x10000 - f;
      const hiCount = 256 - ((inv >> 8) & 0xFF);
      const baseClk = d === 3 ? 6000000 : (d === 2 ? 750000 : (d === 1 ? 93750 : 11718.75));
      const approx = hiCount > 0 ? (baseClk / hiCount) : 0;
      const errStd = approx > 0 ? Math.abs((approx - target) / target) : Infinity;
      if (err12m < errStd && err12m <= 0.025) {
        divisor = 7;
        factor = ((256 - div12m) & 0xFF) << 8;
        actualBaud = 12000000 / div12m;
      } else {
        divisor = d;
        factor = inv & 0xFFFF;
        actualBaud = approx;
      }
    } else if (err12m < Infinity) {
      divisor = 7;
      factor = ((256 - div12m) & 0xFF) << 8;
      actualBaud = 12000000 / div12m;
    } else {
      throw new Error(`CH340 divisor out of range for ${target} bps`);
    }
  }

  const errorPct = +(((actualBaud - target) / target) * 100).toFixed(2);
  if (Math.abs(errorPct) > 2.5) {
    throw new Error(`CH340E 12 MHz baud divisor error too large at ${target} bps (${errorPct > 0 ? '+' : ''}${errorPct}%, actual ${Math.round(actualBaud)} bps)`);
  }

  const regDiv = (divisor | 0x80) & 0xFF; // Bit 7 = immediate USB RX notification (no 32-byte holdoff)
  const reg1312 = ((factor & 0xFF00) | regDiv) & 0xFFFF;
  const reg0f2c = factor & 0xFF;
  return {
    baudRate: target,
    actualBaud: +actualBaud.toFixed(1),
    errorPct,
    reg1312,
    reg0f2c,
    lcr: 0xC3, // LCR_ENABLE_RX (0x80) | LCR_ENABLE_TX (0x40) | LCR_CS8 (0x03)
  };
}

/**
 * Build standard 7-byte USB CDC-ACM 1.1 Line Coding payload (dwDTERate LE32, 1 stop bit, no parity, 8 data bits).
 * Used by NULLLAB WCH CH343P (1a86:55d3) and CH9102 (1a86:55d4) up to 6 Mbps (including 1,288,000 bps Turbo HSU).
 */
export function buildCdcLineCoding(baudRate) {
  const b = Number(baudRate);
  if (!Number.isFinite(b) || b <= 0 || b > 6000000) {
    throw new Error(`Invalid CDC-ACM baud rate: ${baudRate}`);
  }
  const buf = new Uint8Array(7);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, b >>> 0, true);
  buf[4] = 0; // 1 stop bit
  buf[5] = 0; // Parity: none
  buf[6] = 8; // 8 data bits
  return buf;
}

/**
 * Compute WCH CH343 vendor control fallback parameters (CMD_C1 = 0xA1, value = 0xC39C, index = (fct << 8) | dvs).
 */
export function computeCh343VendorBaud(baudRate) {
  const bval = Number(baudRate);
  if (!Number.isFinite(bval) || bval <= 0 || bval > 6000000) {
    throw new Error(`Unsupported CH343 baud rate: ${baudRate}`);
  }
  const candidates = [
    { dvs: 7, clk: 12000000 },
    { dvs: 3, clk: 6000000 },
    { dvs: 2, clk: 750000 },
    { dvs: 1, clk: 93750 },
    { dvs: 0, clk: 11719 },
  ];
  let best = null;
  for (const cand of candidates) {
    let a = Math.floor(cand.clk / bval);
    if (a <= 0 || a >= 0xFF) continue;
    if ((cand.clk / a - bval) > (bval - cand.clk / (a + 1)) && a + 1 < 0xFF) a++;
    const actual = cand.clk / a;
    const err = Math.abs(actual - bval) / bval;
    if (!best || err < best.err) {
      best = { dvs: cand.dvs, fct: (256 - a) & 0xFF, actual, err };
    }
  }
  if (!best) throw new Error(`CH343 divisor out of range for ${bval} bps`);
  return {
    value: 0xC39C, // (CH343_L_E_R | CH343_L_E_T | CH343_L_C8) << 8 | (CH343_L_R_CT | CH343_L_R_CL | CH343_L_R_T)
    index: ((best.fct << 8) | (best.dvs & 0xFF)) & 0xFFFF,
    actualBaud: +best.actual.toFixed(1),
  };
}

/**
 * Compute FTDI FT232R / FT231X / FT232H baud-rate divisor (3,000,000 Hz base clock, 1/8 sub-integer encoding).
 * Returns { value, index, actualBaud, errorPct } for FTDI SIO_SET_BAUD_RATE (request 0x03).
 */
export function computeFtdiBaudRegisters(baudRate) {
  const target = Number(baudRate);
  if (!Number.isFinite(target) || target <= 0 || target > 3000000) {
    throw new Error(`Unsupported FTDI baud rate: ${baudRate}`);
  }
  const fracCode = [0, 3, 2, 4, 1, 5, 6, 7];
  if (target >= 3000000) return { value: 0, index: 0, actualBaud: 3000000, errorPct: 0 };
  if (target === 2000000) return { value: 1, index: 0, actualBaud: 2000000, errorPct: 0 };
  const div8 = Math.max(16, Math.round(24000000 / target)); // 3MHz * 8 / target
  const intPart = div8 >> 3;
  const fracPart = div8 & 0x07;
  const encodedFrac = fracCode[fracPart];
  const encoded = (intPart & 0x3FFF) | ((encodedFrac & 0x03) << 14) | ((encodedFrac & 0x04) << 14);
  const value = encoded & 0xFFFF;
  const index = (encoded >> 16) & 0x01;
  const actualBaud = 24000000 / div8;
  const errorPct = +(((actualBaud - target) / target) * 100).toFixed(2);
  return { value, index, actualBaud: +actualBaud.toFixed(1), errorPct };
}

/**
 * Strip the 2-byte FTDI modem/line status prefix from every bulk-IN USB packet chunk.
 */
export function stripFtdiStatusPackets(bytes, maxPacketSize = 64) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
  const pktSize = Math.max(4, Number(maxPacketSize) || 64);
  const chunks = [];
  for (let off = 0; off < u8.length; off += pktSize) {
    const end = Math.min(u8.length, off + pktSize);
    if (end - off > 2) chunks.push(u8.slice(off + 2, end));
  }
  return chunks.length ? concatBytes(...chunks) : new Uint8Array(0);
}

/**
 * Wrap a PN532 command payload ([cmd, ...params]) inside an ACS ACR122U USB CCID
 * PC_to_RDR_Escape (0x6B) packet carrying pseudo-APDU FF 00 00 00 <Lc> D4 <cmd> <params>.
 */
export function buildCcidEscapeFrame(pn532Payload, seq = 0) {
  const payload = pn532Payload instanceof Uint8Array ? pn532Payload : new Uint8Array(pn532Payload || []);
  const bodyLen = payload.length + 1; // 0xD4 + payload
  const apdu = new Uint8Array(5 + bodyLen);
  apdu[0] = 0xFF;
  apdu[1] = 0x00;
  apdu[2] = 0x00;
  apdu[3] = 0x00;
  apdu[4] = bodyLen & 0xFF;
  apdu[5] = TFI_HOST_TO_PN532; // 0xD4
  apdu.set(payload, 6);

  const pkt = new Uint8Array(10 + apdu.length);
  pkt[0] = 0x6B; // PC_to_RDR_Escape
  const dv = new DataView(pkt.buffer);
  dv.setUint32(1, apdu.length, true);
  pkt[5] = 0x00; // bSlot
  pkt[6] = seq & 0xFF; // bSeq
  pkt[7] = 0x00;
  pkt[8] = 0x00;
  pkt[9] = 0x00;
  pkt.set(apdu, 10);
  return pkt;
}

/**
 * Parse an ACS ACR122U USB CCID RDR_to_PC_Escape (0x83) response packet and extract the
 * PN532 response payload (bytes following TFI 0xD5, with trailing ISO 7816 SW 90 00 stripped).
 */
export function parseCcidEscapeResponse(ccidBytes) {
  const u8 = ccidBytes instanceof Uint8Array ? ccidBytes : new Uint8Array(ccidBytes || []);
  if (u8.length < 10) throw new Error(`CCID response too short (${u8.length}B)`);
  const msgType = u8[0];
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const dataLen = dv.getUint32(1, true);
  const seq = u8[6];
  const status = u8[7];
  const error = u8[8];
  if (msgType !== 0x83 && msgType !== 0x80) {
    throw new Error(`Unexpected CCID message type 0x${msgType.toString(16)}`);
  }
  if (u8.length < 10 + dataLen) {
    throw new Error(`Truncated CCID payload (${u8.length - 10}/${dataLen}B)`);
  }
  let data = u8.slice(10, 10 + dataLen);
  let sw = null;
  if (data.length >= 2) {
    const sw1 = data[data.length - 2];
    const sw2 = data[data.length - 1];
    if (sw1 === 0x90 && sw2 === 0x00) {
      sw = '9000';
      data = data.slice(0, -2);
    } else if (sw1 === 0x63 && sw2 === 0x00) {
      sw = '6300';
      data = data.slice(0, -2);
    }
  }
  const pn532Payload = (data.length && data[0] === TFI_PN532_TO_HOST) ? data.slice(1) : data;
  return { msgType, seq, status, error, sw, pn532Payload, rawData: data };
}

export class WebUsbTransport extends BufferedTransport {
  constructor() {
    super('WebUSB');
    this._device = null;
    this._protocol = 'cdc_ch343'; // 'ch340' | 'cdc_ch343' | 'cp210x' | 'ftdi' | 'pl2303' | 'acr122u_ccid'
    this._ccidSeq = 0;
    this._ccidRxBuf = new Uint8Array(0);
    this._claimedInterfaces = [];
    this._controlInterfaceNumber = 0;
    this._epIn = null;
    this._epOut = null;
    this._packetSizeIn = 64;
    this._packetSizeOut = 64;
    this._readLoopPromise = null;
    this.usbInfo = { vid: '', pid: '' };
    this.boardProfile = { ...BOARD_PROFILES.generic };
    this.baudRate = 115200;
    this.signals = { dataTerminalReady: false, requestToSend: false };
  }

  static isSupported() {
    return typeof navigator !== 'undefined' && Boolean(navigator.usb);
  }

  async _ctrlOutVendor(request, value, index, data = undefined) {
    const res = await this._device.controlTransferOut(
      { requestType: 'vendor', recipient: 'device', request, value: value & 0xFFFF, index: index & 0xFFFF },
      data,
    );
    if (res && res.status && res.status !== 'ok') {
      throw new Error(`WebUSB vendor controlOut 0x${request.toString(16)} failed (${res.status})`);
    }
    return res;
  }

  async _ctrlInVendor(request, value, index, length) {
    const res = await this._device.controlTransferIn(
      { requestType: 'vendor', recipient: 'device', request, value: value & 0xFFFF, index: index & 0xFFFF },
      length,
    );
    if (res && res.status && res.status !== 'ok') {
      throw new Error(`WebUSB vendor controlIn 0x${request.toString(16)} failed (${res.status})`);
    }
    return res && res.data ? new Uint8Array(res.data.buffer, res.data.byteOffset, res.data.byteLength) : new Uint8Array(0);
  }

  async _ctrlOutClass(request, value, data = undefined) {
    const res = await this._device.controlTransferOut(
      { requestType: 'class', recipient: 'interface', request, value: value & 0xFFFF, index: this._controlInterfaceNumber },
      data,
    );
    if (res && res.status && res.status !== 'ok') {
      throw new Error(`WebUSB CDC controlOut 0x${request.toString(16)} failed (${res.status})`);
    }
    return res;
  }

  async setSignals({ dataTerminalReady = false, requestToSend = false } = {}) {
    const dtr = Boolean(dataTerminalReady);
    const rts = Boolean(requestToSend);
    this.signals = { dataTerminalReady: dtr, requestToSend: rts };
    if (!this._device || this._protocol === 'acr122u_ccid') return;
    if (this._protocol === 'ch340') {
      // CH34x: SCL_DTR = 0x20, SCL_RTS = 0x40, active-low bitmask in wValue of vendor request 0xA4
      const mask = (~((dtr ? 0x20 : 0) | (rts ? 0x40 : 0))) & 0xFFFF;
      await this._ctrlOutVendor(0xA4, mask, 0);
    } else if (this._protocol === 'cp210x') {
      // CP210x SET_MHS (0x07): bits 0-1 = DTR/RTS state, bits 8-9 = DTR/RTS write mask (0x0300)
      const val = 0x0300 | (dtr ? 0x01 : 0x00) | (rts ? 0x02 : 0x00);
      await this._device.controlTransferOut({
        requestType: 'vendor', recipient: 'interface', request: 0x07, value: val, index: this._controlInterfaceNumber,
      });
    } else if (this._protocol === 'ftdi') {
      // FTDI SIO_MODEM_CTRL (0x01): bits 0-1 = DTR/RTS, bits 8-9 = write enable mask (0x0300)
      const val = 0x0300 | (dtr ? 0x01 : 0x00) | (rts ? 0x02 : 0x00);
      await this._ctrlOutVendor(0x01, val, this._controlInterfaceNumber);
    } else {
      // Standard CDC-ACM / PL2303 SET_CONTROL_LINE_STATE (0x22): bit 0 = DTR, bit 1 = RTS
      const state = (dtr ? 0x01 : 0x00) | (rts ? 0x02 : 0x00);
      try {
        await this._ctrlOutClass(0x22, state);
      } catch {
        // Vendor-mode CH343 fallback (CMD_C2 = 0xA4, CH343_CTO_D = 0x20, CH343_CTO_R = 0x40)
        const vMask = (~((dtr ? 0x20 : 0) | (rts ? 0x40 : 0))) & 0xFFFF;
        await this._ctrlOutVendor(0xA4, vMask, 0).catch(() => {});
      }
    }
  }

  async pulseReset({ pulseMs = 25, bootMs = 45 } = {}) {
    if (!this._device) return false;
    await this.setSignals({ dataTerminalReady: false, requestToSend: true });
    await sleep(Math.max(5, Math.min(250, Number(pulseMs) || 25)));
    await this.setSignals({ dataTerminalReady: false, requestToSend: false });
    await sleep(Math.max(10, Math.min(300, Number(bootMs) || 45)));
    await this.flushInput();
    return true;
  }

  async _applyDeviceBaud(baudrate) {
    const target = Number(baudrate) || 115200;
    if (this._protocol === 'acr122u_ccid') {
      this.baudRate = 115200;
      return;
    }
    if (this._protocol === 'ch340') {
      const regs = computeCh340BaudRegisters(target);
      await this._ctrlOutVendor(0x9A, 0x1312, regs.reg1312);
      await this._ctrlOutVendor(0x9A, 0x0F2C, regs.reg0f2c);
      await this._ctrlOutVendor(0x9A, 0x2518, regs.lcr);
    } else if (this._protocol === 'cp210x') {
      const baudBuf = new Uint8Array(4);
      new DataView(baudBuf.buffer).setUint32(0, target >>> 0, true);
      await this._device.controlTransferOut(
        { requestType: 'vendor', recipient: 'interface', request: 0x1E, value: 0, index: this._controlInterfaceNumber },
        baudBuf,
      );
      // SET_LINE_CTL (0x03): 0x0800 = 8 data bits, no parity, 1 stop bit
      await this._device.controlTransferOut({
        requestType: 'vendor', recipient: 'interface', request: 0x03, value: 0x0800, index: this._controlInterfaceNumber,
      });
    } else if (this._protocol === 'ftdi') {
      const regs = computeFtdiBaudRegisters(target);
      await this._ctrlOutVendor(0x03, regs.value, (regs.index << 8) | (this._controlInterfaceNumber & 0xFF));
      await this._ctrlOutVendor(0x04, 0x0008, this._controlInterfaceNumber); // 8N1
    } else if (this._protocol === 'pl2303') {
      const coding = buildCdcLineCoding(target);
      await this._ctrlOutClass(0x20, 0, coding);
    } else {
      const coding = buildCdcLineCoding(target);
      let cdcOk = false;
      try {
        await this._ctrlOutClass(0x20, 0, coding);
        cdcOk = true;
      } catch {
        // Fallback to WCH CH343 vendor register programming if device uses vendor-specific descriptors
      }
      if (!cdcOk) {
        const v = computeCh343VendorBaud(target);
        await this._ctrlOutVendor(0xA1, v.value, v.index);
      }
    }
    this.baudRate = target;
  }

  async open({ baudrate = 115200, device = null, settleMs = 30 } = {}) {
    if (!device && !WebUsbTransport.isSupported()) {
      throw new Error('WebUSB API is not supported in this browser. Use Chrome/Edge on Android OTG or Desktop.');
    }
    const usbDevice = device || await navigator.usb.requestDevice({ filters: WEBUSB_DEVICE_FILTERS });
    if (!usbDevice) throw new Error('No USB device selected');
    this._device = usbDevice;
    await usbDevice.open();
    if (!usbDevice.configuration) {
      await usbDevice.selectConfiguration(1);
    }

    const vidNum = usbDevice.vendorId || 0;
    const pidNum = usbDevice.productId || 0;
    const vid = vidNum ? vidNum.toString(16).toLowerCase().padStart(4, '0') : '';
    const pid = pidNum ? pidNum.toString(16).toLowerCase().padStart(4, '0') : '';
    const desc = [usbDevice.manufacturerName || '', usbDevice.productName || ''].join(' ').trim();
    this.usbInfo = { vid, pid };
    this.boardProfile = detectBoardProfile({ vid, pid, description: desc });

    const ifaces = (usbDevice.configuration && usbDevice.configuration.interfaces) || [];
    if (!ifaces.length) {
      await usbDevice.close().catch(() => {});
      this._device = null;
      throw new Error('USB device exposes no configuration interfaces');
    }

    const hasCcidIface = ifaces.some((iface) => {
      const alt = iface.alternate || (iface.alternates && iface.alternates[0]);
      return alt && alt.interfaceClass === 0x0B;
    });
    const isCh340Family = (vidNum === 0x1A86 && (pidNum === 0x7523 || pidNum === 0x5523 || pidNum === 0x5512));
    const isCp210xFamily = (vidNum === 0x10C4 && (pidNum === 0xEA60 || pidNum === 0xEA70 || pidNum === 0xEA71));
    const isFtdiFamily = (vidNum === 0x0403 && (pidNum === 0x6001 || pidNum === 0x6010 || pidNum === 0x6014 || pidNum === 0x6015));
    const isPl2303Family = (vidNum === 0x067B && (pidNum === 0x2303 || pidNum === 0x23A3 || pidNum === 0x23C3));
    const isAcr122u = (vidNum === 0x072F && (pidNum === 0x2200 || pidNum === 0x2214 || pidNum === 0x2224)) || hasCcidIface;

    if (isAcr122u) this._protocol = 'acr122u_ccid';
    else if (isCh340Family) this._protocol = 'ch340';
    else if (isCp210xFamily) this._protocol = 'cp210x';
    else if (isFtdiFamily) this._protocol = 'ftdi';
    else if (isPl2303Family) this._protocol = 'pl2303';
    else this._protocol = 'cdc_ch343';

    this._ccidSeq = 0;
    this._ccidRxBuf = new Uint8Array(0);

    // Claim required interfaces and locate Bulk IN / Bulk OUT endpoints
    this._claimedInterfaces = [];
    this._epIn = null;
    this._epOut = null;
    this._controlInterfaceNumber = 0;

    for (const iface of ifaces) {
      const alt = iface.alternate || (iface.alternates && iface.alternates[0]);
      if (!alt) continue;
      const cls = alt.interfaceClass;
      // Claim CDC Control (0x02), CDC Data (0x0A), CCID (0x0B), or Vendor-Specific (0xFF) interfaces
      if (cls === 0x02 || cls === 0x0A || cls === 0x0B || cls === 0xFF || ifaces.length === 1) {
        await usbDevice.claimInterface(iface.interfaceNumber);
        this._claimedInterfaces.push(iface.interfaceNumber);
        if (cls === 0x02 || cls === 0x0B || (cls === 0xFF && this._claimedInterfaces.length === 1)) {
          this._controlInterfaceNumber = iface.interfaceNumber;
        }
        for (const ep of (alt.endpoints || [])) {
          if (ep.type === 'bulk' && ep.direction === 'in' && this._epIn === null) {
            this._epIn = ep.endpointNumber;
            this._packetSizeIn = ep.packetSize || 64;
          } else if (ep.type === 'bulk' && ep.direction === 'out' && this._epOut === null) {
            this._epOut = ep.endpointNumber;
            this._packetSizeOut = ep.packetSize || 64;
          }
        }
      }
    }

    if (this._epIn === null || this._epOut === null) {
      await this.close();
      throw new Error('Could not locate USB Bulk IN/OUT endpoints on PN532 bridge');
    }

    // Initialize bridge chip & de-assert DTR/RTS cleanly
    const targetBaud = Number(baudrate) || 115200;
    if (this._protocol === 'acr122u_ccid') {
      this.baudRate = 115200;
    } else if (this._protocol === 'ch340') {
      await this._ctrlInVendor(0x5F, 0, 0, 2).catch(() => {});
      await this._ctrlOutVendor(0xA1, 0, 0);
      await this._applyDeviceBaud(targetBaud);
      await this._ctrlInVendor(0x95, 0x2518, 0, 2).catch(() => {});
      await this._ctrlOutVendor(0x9A, 0x2518, 0xC3);
      await this._ctrlInVendor(0x95, 0x0706, 0, 2).catch(() => {});
      await this._ctrlOutVendor(0xA1, 0x501F, 0xD90A);
      await this._applyDeviceBaud(targetBaud);
      await this.setSignals({ dataTerminalReady: false, requestToSend: false });
    } else if (this._protocol === 'cp210x') {
      // IFC_ENABLE (0x00, value=0x0001) + PURGE (0x12, value=0x000F)
      await this._device.controlTransferOut({
        requestType: 'vendor', recipient: 'interface', request: 0x00, value: 0x0001, index: this._controlInterfaceNumber,
      });
      await this._device.controlTransferOut({
        requestType: 'vendor', recipient: 'interface', request: 0x12, value: 0x000F, index: this._controlInterfaceNumber,
      }).catch(() => {});
      await this._applyDeviceBaud(targetBaud);
      await this.setSignals({ dataTerminalReady: false, requestToSend: false });
    } else if (this._protocol === 'ftdi') {
      // SIO_RESET (0x00): 0 = reset, 1 = purge RX, 2 = purge TX; SIO_SET_FLOW_CTRL (0x02): 0 = none
      await this._ctrlOutVendor(0x00, 0x0000, this._controlInterfaceNumber);
      await this._ctrlOutVendor(0x00, 0x0001, this._controlInterfaceNumber).catch(() => {});
      await this._ctrlOutVendor(0x00, 0x0002, this._controlInterfaceNumber).catch(() => {});
      await this._ctrlOutVendor(0x02, 0x0000, this._controlInterfaceNumber).catch(() => {});
      await this._applyDeviceBaud(targetBaud);
      await this.setSignals({ dataTerminalReady: false, requestToSend: false });
    } else if (this._protocol === 'pl2303') {
      // Legacy PL2303HX FIFO reset (best-effort; newer PL2303GC/GT ignore gracefully)
      await this._ctrlOutVendor(0x01, 0x0008, 0x0000).catch(() => {});
      await this._ctrlOutVendor(0x01, 0x0009, 0x0000).catch(() => {});
      await this._applyDeviceBaud(targetBaud);
      await this.setSignals({ dataTerminalReady: false, requestToSend: false });
    } else {
      await this._ctrlInVendor(0x5F, 0, 0, 8).catch(() => {});
      // Keep DTR asserted (0x01) on CDC-ACM / NULLLAB CH343P so the bridge forwards UART frames
      await this.setSignals({ dataTerminalReady: true, requestToSend: false });
      await this._applyDeviceBaud(targetBaud);
    }

    this.label = formatTransportBoardLabel('WebUSB', this.boardProfile, vid, pid);
    this.connected = true;
    this._readLoopPromise = this._pump();
    if (Number(settleMs) > 0) {
      await sleep(Math.min(250, Number(settleMs)));
      await this.flushInput();
    }
  }

  async _pump() {
    try {
      while (this.connected && this._device && this._epIn !== null) {
        const res = await this._device.transferIn(this._epIn, this._packetSizeIn);
        if (!this.connected) break;
        if (res && res.status === 'stall') {
          await this._device.clearHalt('in', this._epIn).catch(() => {});
          continue;
        }
        if (res && res.data && res.data.byteLength > 0) {
          const raw = new Uint8Array(res.data.buffer, res.data.byteOffset, res.data.byteLength);
          if (this._protocol === 'ftdi') {
            const clean = stripFtdiStatusPackets(raw, this._packetSizeIn);
            if (clean.length) this._pushBytes(clean);
          } else if (this._protocol === 'acr122u_ccid') {
            this._ccidRxBuf = concatBytes(this._ccidRxBuf, raw);
            while (this._ccidRxBuf.length >= 10) {
              const dv = new DataView(this._ccidRxBuf.buffer, this._ccidRxBuf.byteOffset, this._ccidRxBuf.byteLength);
              const totalLen = 10 + dv.getUint32(1, true);
              if (this._ccidRxBuf.length < totalLen) break;
              const pkt = this._ccidRxBuf.slice(0, totalLen);
              this._ccidRxBuf = this._ccidRxBuf.slice(totalLen);
              try {
                const parsed = parseCcidEscapeResponse(pkt);
                if (parsed.pn532Payload.length) {
                  this._pushBytes(buildPn532Frame(parsed.pn532Payload, TFI_PN532_TO_HOST));
                }
              } catch {}
            }
          } else {
            this._pushBytes(raw);
          }
        }
      }
    } catch {
      // Device unplugged or closed
    } finally {
      this.connected = false;
    }
  }

  async write(bytes) {
    if (!this.connected || !this._device || this._epOut === null) {
      throw new Error('WebUSB not connected');
    }
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
    if (this._protocol === 'acr122u_ccid') {
      // ACR122U encapsulates PN532 commands via CCID PC_to_RDR_Escape (no UART wakeup/ACK)
      if (equalBytes(u8, WAKEUP_SEQUENCE) || equalBytes(u8, ACK_FRAME)) return;
      let parsed;
      try { parsed = parsePn532Frame(u8); } catch { return; }
      if (parsed.tfi !== TFI_HOST_TO_PN532 || !parsed.payload.length) return;
      const ccidPkt = buildCcidEscapeFrame(parsed.payload, this._ccidSeq = (this._ccidSeq + 1) & 0xFF);
      const chunkMax = Math.max(32, this._packetSizeOut || 64);
      for (let off = 0; off < ccidPkt.length; off += chunkMax) {
        const slice = ccidPkt.slice(off, off + chunkMax);
        const res = await this._device.transferOut(this._epOut, slice);
        if (res && res.status && res.status !== 'ok') {
          throw new Error(`WebUSB CCID transferOut failed (${res.status})`);
        }
      }
      // Synthesize PN532 ACK frame immediately so PN532Driver proceeds to await RDR_to_PC_Escape
      this._pushBytes(ACK_FRAME);
      return;
    }
    const chunkMax = Math.max(32, this._packetSizeOut || 64);
    for (let off = 0; off < u8.length; off += chunkMax) {
      const slice = u8.slice(off, off + chunkMax);
      const res = await this._device.transferOut(this._epOut, slice);
      if (res && res.status && res.status !== 'ok') {
        throw new Error(`WebUSB transferOut failed (${res.status})`);
      }
    }
  }

  async setBaudRate(baudrate) {
    if (!this._device) throw new Error('WebUSB device not open');
    await this._applyDeviceBaud(baudrate);
    const keepDtr = this._protocol === 'cdc_ch343';
    await this.setSignals({ dataTerminalReady: keepDtr, requestToSend: false });
  }

  async close() {
    this.connected = false;
    this._cancelWaiters();
    const dev = this._device;
    this._device = null;
    if (dev) {
      for (const ifaceNum of this._claimedInterfaces) {
        try { await dev.releaseInterface(ifaceNum); } catch {}
      }
      try { await dev.close(); } catch {}
    }
    this._claimedInterfaces = [];
    this._epIn = null;
    this._epOut = null;
  }
}

// =============================================================================
// 2. PYTHON BRIDGE TRANSPORT (Optional local server for Safari/Firefox/Auto-connect)
// =============================================================================

export class PythonBridgeTransport extends BufferedTransport {
  constructor(baseUrl = '') {
    super('Python Serial Bridge');
    this.baseUrl = baseUrl;
    this._es = null;
    this._pendingFlush = false;
    this.usbInfo = { vid: '', pid: '' };
    this.boardProfile = { ...BOARD_PROFILES.generic };
    this.baudRate = 115200;
  }

  static async probe(baseUrl = '') {
    try {
      const r = await fetch(`${baseUrl}/bridge/info`, { cache: 'no-store' });
      if (!r.ok) return null;
      return await r.json();
    } catch {
      return null;
    }
  }

  async open({ port = '', baudrate = 115200 } = {}) {
    const r = await fetch(`${this.baseUrl}/bridge/open`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ port, baudrate }),
    });
    const data = await r.json();
    if (!r.ok || !data.ok) throw new Error(data.error || 'Failed to open Python bridge serial port');
    this.usbInfo = { vid: data.vid || '', pid: data.pid || '' };
    this.boardProfile = detectBoardProfile({ vid: data.vid, pid: data.pid, description: data.description });
    this.baudRate = Number(baudrate) || 115200;
    this.label = formatTransportBoardLabel('Python Bridge', this.boardProfile, '', '', data.port);
    this._pendingFlush = false;
    this.connected = true;

    this._es = new EventSource(`${this.baseUrl}/bridge/stream`);
    this._es.onmessage = (ev) => {
      if (ev.data) this._pushBytes(parseHex(ev.data));
    };
    this._es.onerror = () => {
      // EventSource reconnects automatically unless closed
    };
  }

  async flushInput() {
    await super.flushInput();
    if (this.connected) {
      this._pendingFlush = true;
    }
  }

  async write(bytes) {
    if (!this.connected) throw new Error('Python Bridge not connected');
    const flush = this._pendingFlush;
    this._pendingFlush = false;
    if (flush) this._buf.length = 0;
    const payload = flush ? { hex: fmtHexCompact(bytes), flush: true } : { hex: fmtHexCompact(bytes) };
    const r = await fetch(`${this.baseUrl}/bridge/write`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await r.json();
    if (!r.ok || !data.ok) throw new Error(data.error || 'Bridge write failed');
  }

  async setBaudRate(baudrate) {
    if (!this.connected) throw new Error('Python Bridge not connected');
    const r = await fetch(`${this.baseUrl}/bridge/baud`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ baudrate: Number(baudrate) }),
    });
    const data = await r.json();
    if (!r.ok || !data.ok) throw new Error(data.error || 'Bridge baud change failed');
    this.baudRate = Number(baudrate);
  }

  async pulseReset({ pulseMs = 25, bootMs = 45 } = {}) {
    if (!this.connected) return false;
    const r = await fetch(`${this.baseUrl}/bridge/reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pulse_ms: pulseMs, boot_ms: bootMs }),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok || !data.ok) throw new Error(data.error || 'Bridge RTS reset failed');
    await this.flushInput();
    return true;
  }

  async close() {
    this.connected = false;
    this._pendingFlush = false;
    if (this._es) { this._es.close(); this._es = null; }
    await fetch(`${this.baseUrl}/bridge/close`, { method: 'POST' }).catch(() => {});
  }
}

// =============================================================================
// 3. MOCK NTAG215 & MOCK PN532 TRANSPORT (Demo Mode & Automated Tests)
// =============================================================================

export class MockNTAG215 {
  constructor(uid = parseHex('04AABBCCDD1122')) {
    this.uid = uid;
    this.pages = Array.from({ length: 135 }, () => new Uint8Array(4));
    this.pages[0] = new Uint8Array([uid[0], uid[1], uid[2], 0x88 ^ uid[0] ^ uid[1] ^ uid[2]]);
    this.pages[1] = new Uint8Array(uid.slice(3, 7));
    this.pages[2] = new Uint8Array([uid[3] ^ uid[4] ^ uid[5] ^ uid[6], 0x48, 0x00, 0x00]); // BCC1 + INT + Static lock = 00 00
    this.pages[3] = new Uint8Array([0xE1, 0x10, 0x3E, 0x00]); // NTAG215 CC
    this.pages[4] = new Uint8Array([0x03, 0x00, 0xFE, 0x00]); // Empty NDEF
    this.pages[130] = new Uint8Array([0x00, 0x00, 0x00, 0xBD]); // Dyn lock
    this.pages[131] = new Uint8Array([0x04, 0x00, 0x00, 0xFF]); // CFG0: AUTH0=FF
    this.pages[132] = new Uint8Array([0x00, 0x05, 0x00, 0x00]); // CFG1: ACCESS=00
    this.pages[133] = new Uint8Array([0xFF, 0xFF, 0xFF, 0xFF]); // PWD
    this.pages[134] = new Uint8Array([0x00, 0x00, 0x00, 0x00]); // PACK
    this.authenticated = false;
    this.counter = 7;
    this.signature = Uint8Array.from({ length: 32 }, (_, i) => i);
  }

  _isProtected(page, isWrite) {
    const auth0 = this.pages[131][3];
    if (page < auth0 || this.authenticated) return false;
    const protRead = Boolean(this.pages[132][0] & 0x80);
    return isWrite ? true : protRead;
  }

  _isLocked(page) {
    if (page === 3 && (this.pages[2][2] & 0x08)) return true;
    if (page >= 4 && page <= 15 && (this.pages[2][2] !== 0 || this.pages[2][3] !== 0)) return true;
    if (page >= 16 && page <= 129 && (this.pages[130][0] !== 0 || this.pages[130][1] !== 0 || this.pages[130][2] !== 0)) return true;
    return false;
  }

  exchange(cmd) {
    if (!cmd.length) return { status: 0x13, data: new Uint8Array(0) };
    const op = cmd[0];
    if (op === NTAG_CMD_GET_VERSION) {
      return { status: 0x00, data: new Uint8Array([0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x11, 0x03]) };
    }
    if (op === MIFARE_CMD_READ && cmd.length >= 2) {
      const p = cmd[1];
      const out = new Uint8Array(16);
      for (let i = 0; i < 4; i++) {
        const idx = (p + i) % 135;
        if (this._isProtected(idx, false)) return { status: 0x01, data: new Uint8Array(0) };
        out.set(this.pages[idx], i * 4);
      }
      return { status: 0x00, data: out };
    }
    if (op === NTAG_CMD_FAST_READ && cmd.length >= 3) {
      const [start, end] = [cmd[1], cmd[2]];
      if (start > end || end >= 135) return { status: 0x10, data: new Uint8Array(0) };
      const out = new Uint8Array((end - start + 1) * 4);
      for (let idx = start; idx <= end; idx++) {
        if (this._isProtected(idx, false)) return { status: 0x01, data: new Uint8Array(0) };
        out.set(this.pages[idx], (idx - start) * 4);
      }
      return { status: 0x00, data: out };
    }
    if (op === MIFARE_CMD_UL_WRITE && cmd.length >= 6) {
      const p = cmd[1];
      const d4 = cmd.slice(2, 6);
      if (p < 2 || p >= 135) return { status: 0x10, data: new Uint8Array(0) };
      if (this._isProtected(p, true) || this._isLocked(p)) return { status: 0x01, data: new Uint8Array(0) };
      if (p === 2) {
        this.pages[2][2] |= d4[2];
        this.pages[2][3] |= d4[3];
      } else if (p === 3) {
        for (let i = 0; i < 4; i++) this.pages[3][i] |= d4[i];
      } else if (p === 130) {
        for (let i = 0; i < 3; i++) this.pages[130][i] |= d4[i];
      } else {
        this.pages[p] = new Uint8Array(d4);
      }
      return { status: 0x00, data: new Uint8Array(0) };
    }
    if (op === NTAG_CMD_PWD_AUTH && cmd.length >= 5) {
      if (equalBytes(cmd.slice(1, 5), this.pages[133])) {
        this.authenticated = true;
        return { status: 0x00, data: this.pages[134].slice(0, 2) };
      }
      return { status: 0x14, data: new Uint8Array(0) };
    }
    if (op === NTAG_CMD_READ_CNT) {
      const c = this.counter;
      return { status: 0x00, data: new Uint8Array([c & 0xFF, (c >> 8) & 0xFF, (c >> 16) & 0xFF]) };
    }
    if (op === NTAG_CMD_READ_SIG) {
      return { status: 0x00, data: this.signature };
    }
    return { status: 0x01, data: new Uint8Array(0) };
  }
}

export class MockPN532Transport extends BufferedTransport {
  constructor(tag = new MockNTAG215()) {
    super('Simulator (Mock PN532)');
    this.tag = tag;
    this.registers = { 0x6302: 0x80, 0x6303: 0x80, 0x630D: 0x00, 0x6316: 0x48, 0x633C: 0x10, 0x633D: 0x00 };
    this.paramFlags = 0x14;
    this.gpio = { p3: 0x01, p7: 0x00, i0i1: 0x00 };
    this.rfField = true;
    this.tgApduQueue = [];
    this.tgReplies = [];
    this.usbInfo = { vid: '', pid: '' };
    this.boardProfile = { ...BOARD_PROFILES.generic };
    this.baudRate = 115200;
    this.pn532BaudRate = 115200;
    this.maxCleanBaudRate = Infinity;
    this.minBurstBytesToFail = 0;
    this.wedgedUntilReset = false;
    this.signals = { dataTerminalReady: false, requestToSend: false };
    this.resetPulses = 0;
  }

  async open({ baudrate = 115200, usbInfo = null } = {}) {
    this.baudRate = Number(baudrate) || 115200;
    this.signals = { dataTerminalReady: false, requestToSend: false };
    if (usbInfo) {
      this.usbInfo = { vid: usbInfo.vid || '', pid: usbInfo.pid || '' };
      this.boardProfile = detectBoardProfile(usbInfo);
    }
    this.connected = true;
  }

  async setSignals({ dataTerminalReady = false, requestToSend = false } = {}) {
    this.signals = { dataTerminalReady: Boolean(dataTerminalReady), requestToSend: Boolean(requestToSend) };
  }

  async pulseReset() {
    this.resetPulses += 1;
    this.wedgedUntilReset = false;
    this.pn532BaudRate = 115200;
    this.paramFlags = 0x14;
    await this.flushInput();
    return true;
  }

  async setBaudRate(baudrate) {
    this.baudRate = Number(baudrate);
  }

  async close() {
    this.connected = false;
    this._cancelWaiters();
  }

  _enqueue(cmd, data) {
    this._pushBytes(ACK_FRAME);
    this._pushBytes(buildPn532Frame(concatBytes(new Uint8Array([(cmd + 1) & 0xFF]), data), TFI_PN532_TO_HOST));
  }

  async write(bytes) {
    if (equalBytes(bytes, WAKEUP_SEQUENCE)) return;
    if (equalBytes(bytes, ACK_FRAME)) {
      // Host sends ACK to abort a blocking command (e.g., TgInitAsTarget on Stop Emulation)
      this._cancelWaiters();
      return;
    }
    let parsed;
    try { parsed = parsePn532Frame(bytes); } catch { this._pushBytes(NACK_FRAME); return; }
    if (parsed.tfi !== TFI_HOST_TO_PN532 || !parsed.payload.length) {
      this._pushBytes(NACK_FRAME);
      return;
    }
    const cmd = parsed.payload[0];
    const params = parsed.payload.slice(1);

    if (this.wedgedUntilReset || this.baudRate !== this.pn532BaudRate) {
      return;
    }

    if (cmd === CMD_GET_FIRMWARE_VERSION) {
      this._enqueue(cmd, new Uint8Array([0x32, 0x01, 0x06, 0x07]));
    } else if (cmd === CMD_GET_GENERAL_STATUS) {
      this._enqueue(cmd, new Uint8Array([0x00, 0x00, this.tag ? 0x01 : 0x00, 0x01, 0x00, 0x00, 0x00, 0x80]));
    } else if (cmd === CMD_SET_SERIAL_BAUD_RATE) {
      const codeToBaud = { 0x00: 9600, 0x01: 19200, 0x02: 38400, 0x03: 57600, 0x04: 115200, 0x05: 230400, 0x06: 460800, 0x07: 921600, 0x08: 1288000 };
      const nextBaud = params.length ? codeToBaud[params[0]] : null;
      this._enqueue(cmd, new Uint8Array(0));
      if (nextBaud) this.pn532BaudRate = nextBaud;
    } else if (cmd === CMD_SET_PARAMETERS) {
      if (params.length) this.paramFlags = params[0] & 0xFF;
      this._enqueue(cmd, new Uint8Array(0));
    } else if (cmd === CMD_SAM_CONFIGURATION) {
      this._enqueue(cmd, new Uint8Array(0));
    } else if (cmd === CMD_POWER_DOWN) {
      this._enqueue(cmd, new Uint8Array([0x00]));
    } else if (cmd === CMD_RF_CONFIGURATION) {
      if (params[0] === 0x01 && params.length > 1) {
        this.rfField = Boolean(params[1] & 0x01);
        if (!this.rfField && this.tag && typeof this.tag.onRfOff === 'function') this.tag.onRfOff();
      }
      this._enqueue(cmd, new Uint8Array(0));
    } else if (cmd === CMD_DIAGNOSE) {
      if (params[0] === 0x00 && this.baudRate > this.maxCleanBaudRate && (params.length - 1) >= this.minBurstBytesToFail) {
        const corrupted = new Uint8Array(params);
        corrupted[corrupted.length - 1] ^= 0xFF;
        this._enqueue(cmd, corrupted);
      } else {
        this._enqueue(cmd, params[0] === 0x00 ? params : new Uint8Array([0x00]));
      }
    } else if (cmd === CMD_READ_REGISTER) {
      const out = new Uint8Array(params.length / 2);
      for (let i = 0; i < out.length; i++) {
        const addr = (params[i * 2] << 8) | params[i * 2 + 1];
        out[i] = this.registers[addr] ?? 0x00;
      }
      this._enqueue(cmd, out);
    } else if (cmd === CMD_WRITE_REGISTER) {
      for (let i = 0; i + 2 < params.length; i += 3) {
        const addr = (params[i] << 8) | params[i + 1];
        this.registers[addr] = params[i + 2];
      }
      this._enqueue(cmd, new Uint8Array(0));
    } else if (cmd === CMD_READ_GPIO) {
      this._enqueue(cmd, new Uint8Array([this.gpio.p3, this.gpio.p7, this.gpio.i0i1]));
    } else if (cmd === CMD_WRITE_GPIO) {
      if (params[0] & 0x80) this.gpio.p3 = params[0] & 0x3F;
      if (params.length > 1 && (params[1] & 0x80)) this.gpio.p7 = params[1] & 0x06;
      this._enqueue(cmd, new Uint8Array(0));
    } else if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
      const brTy = params.length > 1 ? params[1] : 0x00;
      const badBcc = this.tag && typeof this.tag.hasInvalidBcc === 'function' && this.tag.hasInvalidBcc();
      const sakVal = this.tag ? (this.tag.sak ?? 0x00) : 0x00;
      const badRats = Boolean((this.paramFlags & 0x10) && (sakVal & 0x20) && this.tag && this.tag.failRatsWithoutAts);
      if (!this.tag || brTy !== 0x00 || badBcc || badRats) {
        this._enqueue(cmd, new Uint8Array([0x00]));
      } else {
        this.tag.authenticated = false;
        if (typeof this.tag.onResetSelection === 'function') this.tag.onResetSelection();
        const u = this.tag.uid;
        const atqa = this.tag.atqa || new Uint8Array([0x00, 0x44]);
        const sak = sakVal;
        const ats = (this.paramFlags & 0x10) ? (this.tag.ats || new Uint8Array(0)) : new Uint8Array(0);
        this._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, atqa[0], atqa[1], sak, u.length]), u, ats));
      }
    } else if (cmd === CMD_IN_AUTO_POLL) {
      if (!this.tag || (typeof this.tag.hasInvalidBcc === 'function' && this.tag.hasInvalidBcc())) {
        this._enqueue(cmd, new Uint8Array([0x00]));
      } else {
        const u = this.tag.uid;
        const atqa = this.tag.atqa || new Uint8Array([0x00, 0x44]);
        const sak = this.tag.sak ?? 0x00;
        const inner = concatBytes(new Uint8Array([0x01, atqa[0], atqa[1], sak, u.length]), u);
        this._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x00, inner.length]), inner));
      }
    } else if (cmd === CMD_IN_DATA_EXCHANGE) {
      if (!this.tag) this._enqueue(cmd, new Uint8Array([0x01]));
      else {
        const { status, data } = this.tag.exchange(params.slice(1));
        this._enqueue(cmd, concatBytes(new Uint8Array([status]), data));
      }
    } else if (cmd === CMD_IN_COMMUNICATE_THRU) {
      if (this.tag && typeof this.tag.communicateThru === 'function') {
        const res = this.tag.communicateThru(params, this.registers);
        if (typeof res.rxLastBits === 'number') {
          this.registers[0x633C] = ((this.registers[0x633C] ?? 0x10) & 0xF8) | (res.rxLastBits & 0x07);
        }
        this._enqueue(cmd, concatBytes(new Uint8Array([res.status ?? 0x00]), res.data || new Uint8Array(0)));
      } else {
        this._enqueue(cmd, concatBytes(new Uint8Array([0x00]), params));
      }
    } else if (cmd === CMD_IN_SELECT || cmd === CMD_IN_DESELECT || cmd === CMD_IN_RELEASE) {
      this._enqueue(cmd, new Uint8Array([0x00]));
    } else if (cmd === CMD_TG_INIT_AS_TARGET) {
      if (this.tgApduQueue.length) {
        this._enqueue(cmd, new Uint8Array([0x08, 0xE0, 0x80]));
      } else {
        // Match real PN532 Target Mode: ACK immediately and wait until an external reader taps
        // or the host aborts via ACK / timeout. Prevents tight 0ms spin-loops in Simulator Mode.
        this._pushBytes(ACK_FRAME);
      }
    } else if (cmd === CMD_TG_GET_DATA) {
      if (this.tgApduQueue.length) {
        this._enqueue(cmd, concatBytes(new Uint8Array([0x00]), this.tgApduQueue.shift()));
      } else {
        this._enqueue(cmd, new Uint8Array([0x29]));
      }
    } else if (cmd === CMD_TG_SET_DATA) {
      this.tgReplies.push(params);
      this._enqueue(cmd, new Uint8Array([0x00]));
    } else if (cmd === CMD_TG_GET_TARGET_STATUS) {
      this._enqueue(cmd, new Uint8Array([0x01, 0x00]));
    } else {
      this._enqueue(cmd, new Uint8Array([0x00]));
    }
  }
}
