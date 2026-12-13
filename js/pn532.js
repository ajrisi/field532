// Complete NXP PN532 HSU Serial Driver (UM0701-02)

import {
  PREAMBLE, STARTCODE1, STARTCODE2, POSTAMBLE,
  TFI_HOST_TO_PN532, TFI_PN532_TO_HOST,
  ACK_FRAME, NACK_FRAME, WAKEUP_SEQUENCE,
  CMD_DIAGNOSE, CMD_GET_FIRMWARE_VERSION, CMD_GET_GENERAL_STATUS,
  CMD_READ_REGISTER, CMD_WRITE_REGISTER, CMD_READ_GPIO, CMD_WRITE_GPIO,
  CMD_SET_SERIAL_BAUD_RATE, CMD_SET_PARAMETERS, CMD_SAM_CONFIGURATION, CMD_POWER_DOWN,
  CMD_RF_CONFIGURATION, CMD_RF_REGULATION_TEST,
  CMD_IN_JUMP_FOR_DEP, CMD_IN_JUMP_FOR_PSL, CMD_IN_LIST_PASSIVE_TARGET,
  CMD_IN_ATR, CMD_IN_PSL, CMD_IN_DATA_EXCHANGE, CMD_IN_COMMUNICATE_THRU,
  CMD_IN_DESELECT, CMD_IN_RELEASE, CMD_IN_SELECT, CMD_IN_AUTO_POLL,
  CMD_TG_INIT_AS_TARGET, CMD_TG_SET_GENERAL_BYTES, CMD_TG_GET_DATA,
  CMD_TG_SET_DATA, CMD_TG_SET_META_DATA, CMD_TG_GET_INITIATOR_COMMAND,
  CMD_TG_RESPONSE_TO_INITIATOR, CMD_TG_GET_TARGET_STATUS,
  COMMAND_NAMES, BAUD_RATE_CODES, HSU_TURBO_BAUD_CANDIDATES, BOARD_PROFILES, equalBytes,
  fmtHex, concatBytes, errorName, sleep,
} from './constants.js';
import { InteractionLog } from './logger.js';

export class PN532Error extends Error {
  constructor(message, code = null) {
    super(message);
    this.name = 'PN532Error';
    this.code = code;
  }
}

export function buildPn532Frame(payload, tfi = TFI_HOST_TO_PN532) {
  const body = concatBytes(new Uint8Array([tfi]), payload);
  const len = body.length;
  if (len === 0) throw new Error('PN532 frame payload cannot be empty');
  let sum = 0;
  for (let i = 0; i < len; i++) sum = (sum + body[i]) & 0xFF;
  const dcs = (-sum) & 0xFF;

  if (len <= 255) {
    const lcs = (-len) & 0xFF;
    return concatBytes(new Uint8Array([PREAMBLE, STARTCODE1, STARTCODE2, len, lcs]), body, new Uint8Array([dcs, POSTAMBLE]));
  }
  if (len <= 265) {
    const lenM = (len >> 8) & 0xFF;
    const lenL = len & 0xFF;
    const lcs = (-(lenM + lenL)) & 0xFF;
    return concatBytes(
      new Uint8Array([PREAMBLE, STARTCODE1, STARTCODE2, 0xFF, 0xFF, lenM, lenL, lcs]),
      body,
      new Uint8Array([dcs, POSTAMBLE]),
    );
  }
  throw new Error(`PN532 frame too large (${len} bytes; max 265)`);
}

export function parsePn532Frame(buf) {
  let idx = -1;
  for (let i = 0; i < buf.length - 1; i++) {
    if (buf[i] === 0x00 && buf[i + 1] === 0xFF) {
      idx = i;
      break;
    }
  }
  if (idx === -1 || idx + 4 > buf.length) {
    throw new PN532Error('No PN532 start-of-packet code found');
  }
  const pos = idx + 2;
  let length, dataStart;
  if (pos + 5 <= buf.length && buf[pos] === 0xFF && buf[pos + 1] === 0xFF) {
    const lenM = buf[pos + 2];
    const lenL = buf[pos + 3];
    const lcs = buf[pos + 4];
    if (((lenM + lenL + lcs) & 0xFF) !== 0) {
      throw new PN532Error(`Extended frame LCS mismatch`);
    }
    length = (lenM << 8) | lenL;
    dataStart = pos + 5;
  } else {
    length = buf[pos];
    const lcs = buf[pos + 1];
    if (length === 0x00 && lcs === 0xFF) throw new PN532Error('Unexpected ACK frame where data expected');
    if (length === 0xFF && lcs === 0x00) throw new PN532Error('Received NACK frame from PN532');
    if (((length + lcs) & 0xFF) !== 0) {
      throw new PN532Error(`Frame LCS mismatch (LEN=0x${length.toString(16)}, LCS=0x${lcs.toString(16)})`);
    }
    dataStart = pos + 2;
  }

  const dataEnd = dataStart + length;
  if (dataEnd + 2 > buf.length) throw new PN532Error('Incomplete PN532 frame');

  const body = buf.slice(dataStart, dataEnd);
  const dcs = buf[dataEnd];
  let sum = dcs;
  for (let i = 0; i < body.length; i++) sum = (sum + body[i]) & 0xFF;
  if (sum !== 0) throw new PN532Error(`Frame DCS checksum mismatch (DCS=0x${dcs.toString(16)})`);

  return { tfi: body[0], payload: body.slice(1), endIndex: dataEnd + 2 };
}

export class PN532Driver {
  constructor(log = new InteractionLog()) {
    this.log = log;
    this.transport = null;
    this.firmwareInfo = null;
    this.boardProfile = { ...BOARD_PROFILES.generic };
    this.currentBaudRate = 115200;
    this.lastTurboResult = null;
    this.rfFieldOn = true;
    this.passiveActivationRetries = 0x20;
    this._maxRetries = { atr: 0x20, psl: 0x01, passiveActivation: 0x20 };
    this._mutex = Promise.resolve();
  }

  get connected() {
    return Boolean(this.transport && this.transport.connected);
  }

  _withLock(fn) {
    const next = this._mutex.then(fn, fn);
    this._mutex = next.catch(() => {});
    return next;
  }

  async connect(transport, opts = {}) {
    await this.disconnect();
    this.transport = transport;
    this.lastTurboResult = null;
    const initialBaud = Number(opts.baudrate) || 115200;
    try {
      await this.transport.open(opts);
      this.currentBaudRate = Number(this.transport.baudRate) || initialBaud;
      this.boardProfile = this.transport.boardProfile || { ...BOARD_PROFILES.generic };
      this.log.add(`Connected via ${this.transport.label}`, { level: 'info', category: 'serial' });
      // Official NXP/libnfc single-burst HSU wakeup + SAMConfiguration (no sleep gap so LowVbat silicon wakes cleanly)
      try {
        await this.sendCommand(CMD_SAM_CONFIGURATION, new Uint8Array([0x01, 0x14, 0x01]), {
          prependBytes: WAKEUP_SEQUENCE,
          logSummary: 'SAMConfiguration (HSU Wakeup + Normal Mode)',
        });
      } catch (firstErr) {
        try {
          // Fallback if board was left mid-command: send abort ACK then single-burst wakeup + SAMConfiguration
          await this.abortAndWakeup();
          await this.sendCommand(CMD_SAM_CONFIGURATION, new Uint8Array([0x01, 0x14, 0x01]), {
            prependBytes: WAKEUP_SEQUENCE,
            logSummary: 'SAMConfiguration (Retry Wakeup + Normal Mode)',
          });
        } catch (retryErr) {
          // If browser was reloaded while PN532 remained powered at a high-speed Turbo HSU baud (e.g. 1.288 Mbps), sweep & recover
          if (opts.autoRecoverBaud === false || typeof this.transport.setBaudRate !== 'function') {
            throw retryErr || firstErr;
          }
          let recovered = false;
          const isMacWebSerial = this.transport && this.transport.constructor && this.transport.constructor.name === 'WebSerialTransport'
            && typeof navigator !== 'undefined'
            && /Mac/i.test(navigator.platform || navigator.userAgent || '');
          const recoveryCandidates = isMacWebSerial
            ? HSU_TURBO_BAUD_CANDIDATES.filter((b) => Number(b) !== 1288000)
            : HSU_TURBO_BAUD_CANDIDATES;
          for (const candidateBaud of recoveryCandidates) {
            if (candidateBaud === initialBaud) continue;
            try {
              await this.transport.setBaudRate(candidateBaud);
              await sleep(20);
              await this.abortAndWakeup();
              await this.sendCommand(CMD_SAM_CONFIGURATION, new Uint8Array([0x01, 0x14, 0x01]), {
                timeoutMs: 350,
                prependBytes: WAKEUP_SEQUENCE,
                logSummary: `SAMConfiguration (Auto-Baud Recovery @ ${candidateBaud} bps)`,
              });
              this.currentBaudRate = candidateBaud;
              this.log.add(`Auto-recovered active PN532 HSU session at ${candidateBaud.toLocaleString()} bps`, {
                level: 'info',
                category: 'serial',
              });
              recovered = true;
              break;
            } catch {
              // Try next candidate baud
            }
          }
          if (!recovered && typeof this.transport.setBaudRate === 'function') {
            await this.transport.setBaudRate(initialBaud).catch(() => {});
            this.currentBaudRate = initialBaud;
          }
          if (!recovered && opts.autoPulseReset !== false && typeof this.transport.pulseReset === 'function') {
            try {
              if (typeof this.transport.setBaudRate === 'function') {
                await this.transport.setBaudRate(115200);
              }
              this.currentBaudRate = 115200;
              await this.transport.pulseReset({ pulseMs: 25, bootMs: 45 });
              await this.sendCommand(CMD_SAM_CONFIGURATION, new Uint8Array([0x01, 0x14, 0x01]), {
                timeoutMs: 500,
                prependBytes: WAKEUP_SEQUENCE,
                logSummary: 'SAMConfiguration (RTS Hardware Reset Recovery @ 115200 bps)',
              });
              this.log.add('Recovered PN532 via RTS# hardware reset pulse @ 115,200 bps', {
                level: 'info',
                category: 'serial',
              });
              recovered = true;
            } catch {
              // Fall through to throw original error
            }
          }
          if (!recovered) throw retryErr || firstErr;
        }
      }
      const fw = await this.getFirmwareVersion();
      this.firmwareInfo = fw;
      await this.setMaxRetries(0x20, 0x01, 0x20);
      if (
        opts.autoTurbo
        && this.boardProfile
        && (this.boardProfile.isNulllab || this.boardProfile.isTeyleten || this.boardProfile.autoTurboOnConnect)
        && this.currentBaudRate === 115200
        && typeof this.transport.setBaudRate === 'function'
      ) {
        this.lastTurboResult = await this.negotiateTurboBaud({ bursts: 3 }).catch(() => null);
      }
      this.log.add(
        `PN532 ready - ${fw.icName} FW ${fw.firmware} (${fw.protocols.join(', ')}) @ ${this.currentBaudRate.toLocaleString()} bps`,
        { level: 'info', category: 'pn532', details: fw },
      );
      return fw;
    } catch (e) {
      // Always release the serial port on failed handshake so Chrome/OS doesn't stay locked on the device
      await this.disconnect();
      throw e;
    }
  }

  async disconnect() {
    if (this.transport) {
      const label = this.transport.label;
      try { await this.transport.close(); } catch {}
      this.transport = null;
      this.firmwareInfo = null;
      this.boardProfile = { ...BOARD_PROFILES.generic };
      this.currentBaudRate = 115200;
      this.lastTurboResult = null;
      this.passiveActivationRetries = 0x20;
      this._maxRetries = { atr: 0x20, psl: 0x01, passiveActivation: 0x20 };
      this.log.add(`Disconnected from ${label}`, { level: 'info', category: 'serial' });
    }
  }

  _ensureConnected() {
    if (!this.connected) throw new PN532Error('PN532 is not connected');
  }

  async wakeup() {
    return this._withLock(async () => {
      this._ensureConnected();
      await this.transport.flushInput();
      await this.transport.write(WAKEUP_SEQUENCE);
      await sleep(25);
      await this.transport.flushInput();
    });
  }

  async abortAndWakeup() {
    return this._withLock(async () => {
      this._ensureConnected();
      await this.transport.flushInput();
      await this.transport.write(ACK_FRAME);
      await sleep(15);
      await this.transport.write(WAKEUP_SEQUENCE);
      await sleep(25);
      await this.transport.flushInput();
    });
  }

  async pulseHardwareReset({ pulseMs = 25, bootMs = 45 } = {}) {
    this._ensureConnected();
    if (typeof this.transport.pulseReset === 'function') {
      if (this.currentBaudRate !== 115200 && typeof this.transport.setBaudRate === 'function') {
        await this.transport.setBaudRate(115200);
        this.currentBaudRate = 115200;
      }
      await this.transport.pulseReset({ pulseMs, bootMs });
    } else {
      await this.abortAndWakeup();
    }
    await this.sendCommand(CMD_SAM_CONFIGURATION, new Uint8Array([0x01, 0x14, 0x01]), {
      prependBytes: WAKEUP_SEQUENCE,
      logSummary: 'SAMConfiguration (Post-RTS Reset + Normal Mode)',
    });
    const fw = await this.getFirmwareVersion();
    this.firmwareInfo = fw;
    this.log.add(`PN532 hardware reset complete (${fw.icName} FW ${fw.firmware} @ ${this.currentBaudRate.toLocaleString()} bps)`, {
      level: 'info',
      category: 'pn532',
    });
    return fw;
  }

  async sendAck() {
    if (this.connected) {
      await this.transport.write(ACK_FRAME);
    }
  }

  async _readAck(deadline) {
    const buf = [];
    while (Date.now() < deadline) {
      const b = await this.transport.readByte(deadline);
      if (b === null) break;
      buf.push(b);
      const n = buf.length;
      if (n >= 6 &&
          buf[n - 6] === 0x00 && buf[n - 5] === 0x00 && buf[n - 4] === 0xFF &&
          buf[n - 3] === 0x00 && buf[n - 2] === 0xFF && buf[n - 1] === 0x00) {
        return new Uint8Array(buf);
      }
      if (n >= 6 &&
          buf[n - 6] === 0x00 && buf[n - 5] === 0x00 && buf[n - 4] === 0xFF &&
          buf[n - 3] === 0xFF && buf[n - 2] === 0x00 && buf[n - 1] === 0x00) {
        throw new PN532Error('PN532 returned NACK frame');
      }
      if (n > 64) break;
    }
    throw new PN532Error(`Timeout waiting for PN532 ACK (got: ${fmtHex(new Uint8Array(buf))})`);
  }

  async _readResponseFrame(deadline) {
    const buf = [];
    // Sync on 0x00 0xFF
    while (Date.now() < deadline) {
      const b = await this.transport.readByte(deadline);
      if (b === null) break;
      buf.push(b);
      if (buf.length >= 2 && buf[buf.length - 2] === 0x00 && buf[buf.length - 1] === 0xFF) {
        break;
      }
    }
    if (buf.length < 2 || buf[buf.length - 2] !== 0x00 || buf[buf.length - 1] !== 0xFF) {
      throw new PN532Error('Timeout waiting for PN532 response start code');
    }

    const hdr = await this.transport.readExact(2, deadline);
    if (hdr.length < 2) throw new PN532Error('Timeout reading PN532 frame length');
    buf.push(...hdr);

    let length;
    if (hdr[0] === 0xFF && hdr[1] === 0xFF) {
      const ext = await this.transport.readExact(3, deadline);
      if (ext.length < 3) throw new PN532Error('Timeout reading extended PN532 frame length');
      buf.push(...ext);
      length = (ext[0] << 8) | ext[1];
    } else if (hdr[0] === 0x00 && hdr[1] === 0xFF) {
      return this._readResponseFrame(deadline);
    } else if (hdr[0] === 0xFF && hdr[1] === 0x00) {
      throw new PN532Error('Received NACK instead of response frame');
    } else {
      length = hdr[0];
    }

    const rest = await this.transport.readExact(length + 2, deadline);
    if (rest.length < length + 2) {
      throw new PN532Error(`Timeout reading PN532 frame body (${rest.length}/${length + 2}B)`);
    }
    buf.push(...rest);
    const raw = new Uint8Array(buf);
    const parsed = parsePn532Frame(raw);
    return { raw, ...parsed };
  }

  async sendCommand(cmd, params = new Uint8Array(0), {
    timeoutMs = 1200,
    expectResponse = true,
    logSummary = null,
    category = 'pn532',
    afterResponse = null,
    prependBytes = null,
    quiet = false,
    quietEmptyTarget = false,
    quietTimeout = false,
  } = {}) {
    return this._withLock(async () => {
      this._ensureConnected();
      const t0 = Date.now();
      const payload = concatBytes(new Uint8Array([cmd]), params);
      const frame = buildPn532Frame(payload);
      const wireBytes = prependBytes && prependBytes.length ? concatBytes(prependBytes, frame) : frame;
      const cmdName = COMMAND_NAMES[cmd] || `CMD_0x${cmd.toString(16).toUpperCase().padStart(2, '0')}`;

      await this.transport.flushInput();
      await this.transport.write(wireBytes);

      const deadline = Date.now() + timeoutMs;
      let ack;
      try {
        ack = await this._readAck(deadline);
      } catch (e) {
        if (!(quietTimeout && e.message && e.message.includes('Timeout'))) {
          this.log.add(`${logSummary || cmdName} - ${e.message}`, { level: 'error', category, tx: frame, ms: Date.now() - t0 });
        }
        throw e;
      }

      if (!expectResponse) {
        if (!quiet) {
          this.log.add(logSummary || `${cmdName} (ACK only)`, { level: 'tx', category, tx: frame, rx: ack, ms: Date.now() - t0 });
        }
        return new Uint8Array(0);
      }

      let resp;
      try {
        resp = await this._readResponseFrame(deadline);
      } catch (e) {
        // Per NXP UM0701-02 §6.2.1.3 & libnfc: abort any stuck blocking command on timeout by sending ACK
        const isTimeout = Boolean(e.message && e.message.includes('Timeout'));
        if (isTimeout && this.connected) {
          try {
            await this.transport.write(ACK_FRAME);
            await sleep(15);
            await this.transport.flushInput();
          } catch {}
        }
        if (!(quietTimeout && isTimeout)) {
          this.log.add(`${logSummary || cmdName} - ${e.message}`, {
            level: isTimeout ? 'warn' : 'error',
            category, tx: frame, rx: ack, ms: Date.now() - t0,
          });
        }
        throw e;
      }

      const fullRx = concatBytes(ack, resp.raw);
      // PN532 application-level error frame (00 00 FF 01 FF 7F 81 00) has TFI=0x7F and empty payload
      if (resp.tfi === 0x7F || (resp.payload.length && resp.payload[0] === 0x7F)) {
        this.log.add(`${cmdName} - PN532 syntax/application error frame (0x7F)`, { level: 'error', category, tx: frame, rx: fullRx, ms: Date.now() - t0 });
        throw new PN532Error('PN532 syntax/application error frame (0x7F)', 0x7F);
      }
      if (resp.tfi !== TFI_PN532_TO_HOST) {
        throw new PN532Error(`Unexpected TFI 0x${resp.tfi.toString(16)}`);
      }
      if (!resp.payload.length) throw new PN532Error('Empty PN532 response');
      const expectedCmd = (cmd + 1) & 0xFF;
      if (resp.payload[0] !== expectedCmd) {
        throw new PN532Error(`Unexpected response opcode 0x${resp.payload[0].toString(16)} (expected 0x${expectedCmd.toString(16)})`);
      }

      const data = resp.payload.slice(1);
      if (typeof afterResponse === 'function') await afterResponse(data);
      const skipEmptyTargetLog = quietEmptyTarget && (!data.length || data[0] === 0);
      if (!quiet && !skipEmptyTargetLog) {
        this.log.add(logSummary || `${cmdName} -> OK (${data.length}B)`, {
          level: 'rx', category, tx: frame, rx: fullRx, ms: Date.now() - t0,
        });
      }
      return data;
    });
  }

  async sendRawBytes(raw, timeoutMs = 1000) {
    return this._withLock(async () => {
      this._ensureConnected();
      const t0 = Date.now();
      await this.transport.flushInput();
      await this.transport.write(raw);
      const deadline = Date.now() + timeoutMs;
      const out = [];
      while (Date.now() < deadline) {
        const b = await this.transport.readByte(Math.min(deadline, Date.now() + (out.length ? 80 : 250)));
        if (b === null) {
          if (out.length) break;
          continue;
        }
        out.push(b);
      }
      const rx = new Uint8Array(out);
      this.log.add(`Raw serial TX (${raw.length}B) / RX (${rx.length}B)`, {
        level: rx.length ? 'rx' : 'tx', category: 'serial', tx: raw, rx, ms: Date.now() - t0,
      });
      return rx;
    });
  }

  // --- Miscellaneous Commands ---
  async diagnose(numTest, data = new Uint8Array(0), timeoutMs = 2000) {
    return this.sendCommand(CMD_DIAGNOSE, concatBytes(new Uint8Array([numTest]), data), {
      timeoutMs, logSummary: `Diagnose test 0x${numTest.toString(16).toUpperCase().padStart(2, '0')}`,
    });
  }

  async getFirmwareVersion() {
    const r = await this.sendCommand(CMD_GET_FIRMWARE_VERSION, new Uint8Array(0), { logSummary: 'GetFirmwareVersion' });
    if (r.length < 4) throw new PN532Error('Short GetFirmwareVersion response');
    const [ic, ver, rev, support] = r;
    const protocols = [];
    if (support & 0x01) protocols.push('ISO/IEC 14443-A');
    if (support & 0x02) protocols.push('ISO/IEC 14443-B');
    if (support & 0x04) protocols.push('ISO 18092');
    return {
      ic, icName: `PN5${ic.toString(16).toUpperCase().padStart(2, '0')}`,
      ver, rev, firmware: `${ver}.${rev}`, support, protocols,
    };
  }

  async getGeneralStatus() {
    const r = await this.sendCommand(CMD_GET_GENERAL_STATUS, new Uint8Array(0), { logSummary: 'GetGeneralStatus' });
    if (r.length < 4) throw new PN532Error('Short GetGeneralStatus response');
    const [err, field, nbTg] = r;
    const targets = [];
    let pos = 3;
    for (let i = 0; i < nbTg && pos + 4 <= r.length; i++) {
      targets.push({ tg: r[pos], brRx: r[pos + 1], brTx: r[pos + 2], type: r[pos + 3] });
      pos += 4;
    }
    return {
      lastError: err, lastErrorText: errorName(err),
      externalRfField: Boolean(field), nbTg, targets,
      samStatus: pos < r.length ? r[pos] : 0,
    };
  }

  async readRegister(addrs) {
    const params = new Uint8Array(addrs.length * 2);
    addrs.forEach((a, i) => { params[i * 2] = (a >> 8) & 0xFF; params[i * 2 + 1] = a & 0xFF; });
    const r = await this.sendCommand(CMD_READ_REGISTER, params, {
      logSummary: `ReadRegister (${addrs.map((a) => '0x' + a.toString(16).toUpperCase().padStart(4, '0')).join(', ')})`,
    });
    const out = {};
    addrs.forEach((a, i) => { if (i < r.length) out[a] = r[i]; });
    return out;
  }

  async writeRegister(pairs) {
    const params = new Uint8Array(pairs.length * 3);
    pairs.forEach(([a, v], i) => {
      params[i * 3] = (a >> 8) & 0xFF;
      params[i * 3 + 1] = a & 0xFF;
      params[i * 3 + 2] = v & 0xFF;
    });
    await this.sendCommand(CMD_WRITE_REGISTER, params, {
      logSummary: `WriteRegister (${pairs.map(([a, v]) => `0x${a.toString(16).toUpperCase()}=0x${v.toString(16).toUpperCase()}`).join(', ')})`,
    });
  }

  async readGPIO() {
    const r = await this.sendCommand(CMD_READ_GPIO, new Uint8Array(0), { logSummary: 'ReadGPIO' });
    if (r.length < 3) throw new PN532Error('Short ReadGPIO response');
    return { p3: r[0], p7: r[1], i0i1: r[2] };
  }

  async writeGPIO(p3 = null, p7 = null) {
    const p3b = p3 !== null ? (0x80 | (p3 & 0x3F)) : 0x00;
    const p7b = p7 !== null ? (0x80 | (p7 & 0x06)) : 0x00;
    await this.sendCommand(CMD_WRITE_GPIO, new Uint8Array([p3b, p7b]), {
      logSummary: `WriteGPIO (P3=0x${p3b.toString(16).toUpperCase()}, P7=0x${p7b.toString(16).toUpperCase()})`,
    });
  }

  async setSerialBaudRate(baud) {
    const targetBaud = Number(baud);
    const code = BAUD_RATE_CODES[targetBaud];
    if (code === undefined) throw new Error(`Unsupported baud rate: ${baud}`);
    await this.sendCommand(CMD_SET_SERIAL_BAUD_RATE, new Uint8Array([code]), {
      logSummary: `SetSerialBaudRate (${targetBaud})`,
      afterResponse: async () => {
        // Send confirmation ACK and switch host serial port baud atomically inside _withLock
        await this.transport.write(ACK_FRAME);
        await sleep(25);
        if (typeof this.transport.setBaudRate === 'function') {
          await this.transport.setBaudRate(targetBaud);
          await sleep(20);
          await this.transport.flushInput();
        }
        this.currentBaudRate = targetBaud;
      },
    });
  }

  /**
   * Run multi-burst alternating-edge Diagnose (0x00, NumTst=0x00) loopback checks
   * (64-byte payloads on WCH CH340E / Teyleten V2.0 to catch stop-bit stretching & Linux ch341 divisor skew;
   * 16-byte payloads on NULLLAB CH343P at 1.288 Mbps).
   */
  async verifyCommLoopback({ bursts = 3, payloadBytes = null, timeoutMs = 500 } = {}) {
    const seed = [
      0x55, 0xAA, 0x01, 0x02, 0x03, 0x04, 0xF0, 0x0F,
      0xA5, 0x5A, 0x0F, 0xF0, 0x12, 0x34, 0x56, 0x78,
    ];
    const requestedLen = Number(payloadBytes) || (this.boardProfile && this.boardProfile.loopbackPayloadBytes) || 16;
    const len = Math.max(8, Math.min(240, requestedLen));
    const pattern = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      pattern[i] = (seed[i % seed.length] ^ ((i * 0x1D) & 0xFF)) & 0xFF;
    }
    // Preserve exact 16-byte canonical vector when len === 16
    if (len === 16) pattern.set(seed);
    const rtts = [];
    for (let i = 0; i < bursts; i++) {
      const t0 = Date.now();
      try {
        const resp = await this.diagnose(0x00, pattern, timeoutMs);
        const dt = Math.max(0, Date.now() - t0);
        const echoed = (resp.length === pattern.length + 1 && resp[0] === 0x00) ? resp.slice(1) : resp;
        if (!equalBytes(echoed, pattern)) {
          return {
            ok: false,
            burstsPassed: i,
            burstsTotal: bursts,
            avgRttMs: null,
            error: `Loopback bit mismatch on burst ${i + 1}/${bursts} (got ${fmtHex(resp)})`,
          };
        }
        rtts.push(dt);
      } catch (err) {
        return {
          ok: false,
          burstsPassed: i,
          burstsTotal: bursts,
          avgRttMs: null,
          error: err.message || String(err),
        };
      }
    }
    const sum = rtts.reduce((a, b) => a + b, 0);
    return {
      ok: true,
      payloadBytes: len,
      burstsPassed: bursts,
      burstsTotal: bursts,
      avgRttMs: rtts.length ? +(sum / rtts.length).toFixed(1) : 0,
      minRttMs: rtts.length ? Math.min(...rtts) : 0,
      maxRttMs: rtts.length ? Math.max(...rtts) : 0,
      error: '',
    };
  }

  /**
   * Automatically step from the board profile's highest supported Turbo HSU baud rate
   * (1,288,000 bps on NULLLAB WCH CH343P) downward, verifying zero-BER loopback before locking.
   */
  async negotiateTurboBaud({ candidates = null, bursts = 3, timeoutMs = 450 } = {}) {
    const startBaud = this.currentBaudRate || 115200;
    const rawList = Array.isArray(candidates) && candidates.length
      ? candidates
      : ((this.boardProfile && Array.isArray(this.boardProfile.turboCandidates) && this.boardProfile.turboCandidates.length)
        ? this.boardProfile.turboCandidates
        : [921600, 460800, 230400, 115200]);
    const isMacWebSerial = !Array.isArray(candidates)
      && this.transport && this.transport.constructor && this.transport.constructor.name === 'WebSerialTransport'
      && typeof navigator !== 'undefined'
      && /Mac/i.test(navigator.platform || navigator.userAgent || '');
    const filteredList = isMacWebSerial ? rawList.filter((b) => Number(b) !== 1288000) : rawList;
    const ordered = Array.from(new Set([...filteredList.map(Number), startBaud, 115200]))
      .filter((b) => BAUD_RATE_CODES[b] !== undefined);

    const attempts = [];
    for (let idx = 0; idx < ordered.length; idx++) {
      const targetBaud = ordered[idx];
      let switched = false;
      try {
        if (targetBaud !== this.currentBaudRate) {
          await this.setSerialBaudRate(targetBaud);
        }
        switched = true;
        const loopback = await this.verifyCommLoopback({ bursts, timeoutMs });
        attempts.push({ baud: targetBaud, ok: loopback.ok, avgRttMs: loopback.avgRttMs, error: loopback.error });
        if (loopback.ok) {
          this.log.add(
            `Turbo HSU locked at ${targetBaud.toLocaleString()} bps (${(targetBaud / 115200).toFixed(1)}x · ${bursts}/${bursts} loopback OK · ${loopback.avgRttMs}ms RTT)`,
            { level: 'info', category: 'serial' },
          );
          return {
            baud: targetBaud,
            code: BAUD_RATE_CODES[targetBaud],
            speedup: +(targetBaud / 115200).toFixed(1),
            loopback,
            attempts,
          };
        }
      } catch (err) {
        attempts.push({ baud: targetBaud, ok: false, avgRttMs: null, error: err.message || String(err) });
      }

      // Recover serial synchronization before trying the next lower candidate
      if (typeof this.transport.setBaudRate === 'function') {
        const nextFallback = ordered[idx + 1] || startBaud;
        let synced = false;
        if (switched) {
          try {
            await this.setSerialBaudRate(nextFallback);
            synced = true;
          } catch {
            // Fall through to baud probe
          }
        }
        if (!synced) {
          for (const probeBaud of Array.from(new Set([startBaud, 115200, targetBaud]))) {
            try {
              await this.transport.setBaudRate(probeBaud);
              await sleep(20);
              await this.transport.flushInput();
              await this.getFirmwareVersion(300);
              this.currentBaudRate = probeBaud;
              synced = true;
              break;
            } catch {
              // Keep probing
            }
          }
        }
        if (!synced && typeof this.transport.pulseReset === 'function') {
          try {
            await this.transport.setBaudRate(115200);
            await this.transport.pulseReset({ pulseMs: 25, bootMs: 45 });
            await this.sendCommand(CMD_SAM_CONFIGURATION, new Uint8Array([0x01, 0x14, 0x01]), {
              timeoutMs: 400,
              prependBytes: WAKEUP_SEQUENCE,
              logSummary: 'SAMConfiguration (Turbo Fallback Reset @ 115200 bps)',
            });
            await this.getFirmwareVersion(300);
            this.currentBaudRate = 115200;
            synced = true;
          } catch {
            // Still unsynced
          }
        }
        if (!synced) {
          throw new PN532Error(
            `Turbo HSU switch to ${targetBaud.toLocaleString()} bps lost serial sync (host OS/driver could not lock ${targetBaud.toLocaleString()} bps). Unplug and replug the PN532 USB cable to reset to 115,200 bps.`,
          );
        }
      }
    }
    throw new PN532Error(`Turbo HSU baud negotiation failed across [${ordered.join(', ')}] bps`);
  }

  async setParameters(flags) {
    await this.sendCommand(CMD_SET_PARAMETERS, new Uint8Array([flags & 0xFF]), {
      logSummary: `SetParameters (0x${(flags & 0xFF).toString(16).toUpperCase().padStart(2, '0')})`,
    });
  }

  async samConfiguration(mode = 0x01, timeout = 0x14, irq = 0x01) {
    await this.sendCommand(CMD_SAM_CONFIGURATION, new Uint8Array([mode, timeout, irq]), {
      logSummary: `SAMConfiguration (mode=0x${mode.toString(16)})`,
    });
  }

  async powerDown(wakeupEnable = 0x10, generateIrq = null) {
    const p = generateIrq === null ? new Uint8Array([wakeupEnable]) : new Uint8Array([wakeupEnable, generateIrq]);
    const r = await this.sendCommand(CMD_POWER_DOWN, p, { logSummary: `PowerDown (wakeup=0x${wakeupEnable.toString(16)})` });
    return r[0] || 0;
  }

  // --- RF Communication Commands ---
  async rfConfiguration(cfgItem, cfgData, { quiet = false } = {}) {
    await this.sendCommand(CMD_RF_CONFIGURATION, concatBytes(new Uint8Array([cfgItem]), cfgData), {
      logSummary: `RFConfiguration (item=0x${cfgItem.toString(16).toUpperCase().padStart(2, '0')}, ${fmtHex(cfgData)})`,
      quiet,
    });
    if (cfgItem === 0x01 && cfgData.length) this.rfFieldOn = Boolean(cfgData[0] & 0x01);
    if (cfgItem === 0x05 && cfgData.length >= 3) {
      this._maxRetries = {
        atr: cfgData[0] & 0xFF,
        psl: cfgData[1] & 0xFF,
        passiveActivation: cfgData[2] & 0xFF,
      };
      this.passiveActivationRetries = this._maxRetries.passiveActivation;
    }
  }

  async setRfField(on, autoRfca = false, { quiet = false } = {}) {
    await this.rfConfiguration(0x01, new Uint8Array([(autoRfca ? 0x02 : 0x00) | (on ? 0x01 : 0x00)]), { quiet });
  }

  async setMaxRetries(atr = 0x20, psl = 0x01, passiveActivation = 0x20, { quiet = false } = {}) {
    await this.rfConfiguration(0x05, new Uint8Array([atr & 0xFF, psl & 0xFF, passiveActivation & 0xFF]), { quiet });
  }

  async ensurePassiveRetries(passiveActivation = 0x20, { atr = 0x20, psl = 0x01, quiet = true } = {}) {
    const wantAtr = atr & 0xFF;
    const wantPsl = psl & 0xFF;
    const wantPassive = passiveActivation & 0xFF;
    if (
      this._maxRetries
      && this.passiveActivationRetries === wantPassive
      && this._maxRetries.atr === wantAtr
      && this._maxRetries.psl === wantPsl
    ) {
      return false;
    }
    await this.setMaxRetries(wantAtr, wantPsl, wantPassive, { quiet });
    return true;
  }

  async rfRegulationTest(txMode) {
    await this.sendCommand(CMD_RF_REGULATION_TEST, new Uint8Array([txMode & 0xFF]), {
      expectResponse: false, logSummary: `RFRegulationTest (0x${txMode.toString(16)})`,
    });
  }

  // --- Initiator Commands ---
  async inListPassiveTarget(maxTg = 1, brTy = 0x00, initiatorData = new Uint8Array(0), timeoutMs = 1200, { quiet = false, quietEmpty = false, quietTimeout = false } = {}) {
    // Per NXP UM0701-02 §7.3.5: Type B (0x03) requires 1B AFI, and FeliCa (0x01/0x02) requires 5B Polling payload
    let initData = initiatorData instanceof Uint8Array ? initiatorData : new Uint8Array(initiatorData || []);
    if (!initData.length) {
      if (brTy === 0x03) initData = new Uint8Array([0x00]); // AFI = 0x00 (all families)
      else if (brTy === 0x01 || brTy === 0x02) initData = new Uint8Array([0x00, 0xFF, 0xFF, 0x01, 0x00]); // FeliCa wildcard Polling
    }
    const r = await this.sendCommand(
      CMD_IN_LIST_PASSIVE_TARGET,
      concatBytes(new Uint8Array([maxTg, brTy]), initData),
      {
        timeoutMs,
        logSummary: `InListPassiveTarget (BrTy=0x${brTy.toString(16).padStart(2, '0')})`,
        category: 'tag',
        quiet,
        quietEmptyTarget: quietEmpty,
        quietTimeout,
      },
    );
    if (!r.length || r[0] === 0) return [];
    const nbTg = r[0];
    const targets = [];
    let pos = 1;
    for (let i = 0; i < nbTg && pos < r.length; i++) {
      if (brTy === 0x00) {
        const tg = r[pos];
        const atqa = r.slice(pos + 1, pos + 3);
        const sak = r[pos + 3];
        const uidLen = r[pos + 4];
        const uid = r.slice(pos + 5, pos + 5 + uidLen);
        pos += 5 + uidLen;
        let ats = new Uint8Array(0);
        // Guard ATS bounds in case fAutomaticRATS is disabled or clone card omits ATS despite SAK&0x20
        if (pos < r.length && (sak & 0x20) && r[pos] > 0 && pos + r[pos] <= r.length) {
          const atsLen = r[pos];
          ats = r.slice(pos, pos + atsLen);
          pos += atsLen;
        }
        targets.push({ tg, protocol: 'ISO14443-A', atqa, sak, uid, ats });
      } else if (brTy === 0x01 || brTy === 0x02) {
        const tg = r[pos];
        const polLen = r[pos + 1];
        const polRes = r.slice(pos + 1, pos + 1 + polLen);
        pos += 1 + polLen;
        targets.push({
          tg, protocol: brTy === 0x01 ? 'FeliCa 212k' : 'FeliCa 424k',
          uid: polRes.slice(2, 10), pmm: polRes.slice(10, 18), raw: polRes,
        });
      } else if (brTy === 0x03) {
        const tg = r[pos];
        const atqb = r.slice(pos + 1, pos + 13);
        pos += 13;
        const attribLen = pos < r.length ? r[pos] : 0;
        const attrib = r.slice(pos + 1, pos + 1 + attribLen);
        pos += 1 + attribLen;
        targets.push({ tg, protocol: 'ISO14443-B', uid: atqb.slice(1, 5), atqb, attrib });
      } else if (brTy === 0x04) {
        const tg = r[pos];
        const atqa = r.slice(pos + 1, pos + 3);
        const uid = r.slice(pos + 3, pos + 7);
        pos += 7;
        targets.push({ tg, protocol: 'Jewel/Topaz', atqa, uid });
      } else {
        targets.push({ tg: r[pos], protocol: `BrTy 0x${brTy.toString(16)}`, raw: r.slice(pos) });
        break;
      }
    }
    return targets;
  }

  async inAutoPoll(pollNr = 1, period = 1, types = new Uint8Array([0x00, 0x03, 0x01]), timeoutMs = 2000) {
    const r = await this.sendCommand(
      CMD_IN_AUTO_POLL,
      concatBytes(new Uint8Array([pollNr, period]), types),
      { timeoutMs, logSummary: `InAutoPoll (${fmtHex(types)})`, category: 'tag' },
    );
    if (!r.length || r[0] === 0) return [];
    const nbTg = r[0];
    const results = [];
    let pos = 1;
    for (let i = 0; i < nbTg && pos + 2 <= r.length; i++) {
      const type = r[pos];
      const ln = r[pos + 1];
      results.push({ type, data: r.slice(pos + 2, pos + 2 + ln) });
      pos += 2 + ln;
    }
    return results;
  }

  async inDataExchange(tg, data, timeoutMs = 1200) {
    const r = await this.sendCommand(
      CMD_IN_DATA_EXCHANGE,
      concatBytes(new Uint8Array([tg]), data),
      { timeoutMs, logSummary: `InDataExchange (tg=${tg}, ${fmtHex(data.slice(0, 6))}${data.length > 6 ? '…' : ''})`, category: 'tag' },
    );
    if (!r.length) throw new PN532Error('Empty InDataExchange response');
    let status = r[0] & 0x3F;
    let mi = Boolean(r[0] & 0x40); // ISO-DEP More Information (chaining >254B response)
    const chunks = [r.slice(1)];
    while (status === 0 && mi && chunks.length < 16) {
      const next = await this.sendCommand(
        CMD_IN_DATA_EXCHANGE,
        new Uint8Array([tg]),
        { timeoutMs, logSummary: `InDataExchange (tg=${tg}, MI chain #${chunks.length + 1})`, category: 'tag' },
      );
      if (!next.length) break;
      status = next[0] & 0x3F;
      mi = Boolean(next[0] & 0x40);
      chunks.push(next.slice(1));
    }
    return { status, data: concatBytes(...chunks), chained: chunks.length > 1 };
  }

  async inCommunicateThru(data, timeoutMs = 1200) {
    const r = await this.sendCommand(CMD_IN_COMMUNICATE_THRU, data, {
      timeoutMs, logSummary: `InCommunicateThru (${fmtHex(data.slice(0, 8))})`, category: 'tag',
    });
    if (!r.length) throw new PN532Error('Empty InCommunicateThru response');
    return { status: r[0] & 0x3F, data: r.slice(1) };
  }

  async inJumpForDEP(actPass = 1, br = 2, next = 0, extra = new Uint8Array(0)) {
    return this.sendCommand(CMD_IN_JUMP_FOR_DEP, concatBytes(new Uint8Array([actPass, br, next]), extra), { timeoutMs: 2000 });
  }
  async inJumpForPSL(actPass = 1, br = 2, next = 0, extra = new Uint8Array(0)) {
    return this.sendCommand(CMD_IN_JUMP_FOR_PSL, concatBytes(new Uint8Array([actPass, br, next]), extra), { timeoutMs: 2000 });
  }
  async inATR(tg, next = 0, extra = new Uint8Array(0)) {
    return this.sendCommand(CMD_IN_ATR, concatBytes(new Uint8Array([tg, next]), extra));
  }
  async inPSL(tg, brIt, brTi) {
    const r = await this.sendCommand(CMD_IN_PSL, new Uint8Array([tg, brIt, brTi]));
    return r[0] || 0;
  }

  /**
   * Parse ISO 14443-4 ATS TA1 bitrate capabilities and negotiate the highest supported
   * symmetric RF bitrate (212 / 424 / 848 kbps) via PN532 InPSL (0x4E).
   */
  async negotiateHighSpeedIso14443A(tg, atsBytes, { maxKbps = 424 } = {}) {
    const ats = atsBytes instanceof Uint8Array ? atsBytes : new Uint8Array(atsBytes || []);
    const supportedKbps = [106];
    let bestCode = 0x00;
    let bestKbps = 106;
    // ATS format: [TL, T0, (TA1 if T0 & 0x10), ...]
    if (ats.length >= 3 && (ats[1] & 0x10)) {
      const ta1 = ats[2];
      const both212 = Boolean((ta1 & 0x01) && (ta1 & 0x10));
      const both424 = Boolean((ta1 & 0x02) && (ta1 & 0x20));
      const both848 = Boolean((ta1 & 0x04) && (ta1 & 0x40));
      if (both212) supportedKbps.push(212);
      if (both424) supportedKbps.push(424);
      if (both848) supportedKbps.push(848);
      if (both848 && maxKbps >= 848) { bestCode = 0x03; bestKbps = 848; }
      else if (both424 && maxKbps >= 424) { bestCode = 0x02; bestKbps = 424; }
      else if (both212 && maxKbps >= 212) { bestCode = 0x01; bestKbps = 212; }
    }
    if (bestCode === 0x00) {
      return { negotiated: false, kbps: 106, brCode: 0x00, supportedKbps };
    }
    const status = await this.inPSL(tg, bestCode, bestCode);
    if (status === 0x00) {
      this.log.add(`ISO 14443-4 PPS negotiated ${bestKbps} kbps via InPSL (0x4E)`, { level: 'tag', category: 'pn532' });
      return { negotiated: true, kbps: bestKbps, brCode: bestCode, supportedKbps };
    }
    return { negotiated: false, kbps: 106, brCode: 0x00, status, supportedKbps };
  }
  async inSelect(tg) {
    const r = await this.sendCommand(CMD_IN_SELECT, new Uint8Array([tg]));
    return r[0] || 0;
  }
  async inDeselect(tg = 0) {
    const r = await this.sendCommand(CMD_IN_DESELECT, new Uint8Array([tg]));
    return r[0] || 0;
  }
  async inRelease(tg = 0) {
    const r = await this.sendCommand(CMD_IN_RELEASE, new Uint8Array([tg]));
    return r[0] || 0;
  }

  // --- Target / Card Emulation Commands ---
  async tgInitAsTarget({
    mode = 0x05,
    mifareParams = new Uint8Array([0x04, 0x00, 0x12, 0x34, 0x56, 0x20]),
    felicaParams = new Uint8Array([0x01, 0xFE, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xFF, 0xFF]),
    nfcid3t = new Uint8Array([0xAA, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]),
    generalBytes = new Uint8Array(0),
    historicalBytes = new Uint8Array(0),
    timeoutMs = 2000,
  } = {}) {
    const params = concatBytes(
      new Uint8Array([mode]),
      mifareParams.slice(0, 6),
      felicaParams.slice(0, 18),
      nfcid3t.slice(0, 10),
      new Uint8Array([generalBytes.length]), generalBytes,
      new Uint8Array([historicalBytes.length]), historicalBytes,
    );
    const r = await this.sendCommand(CMD_TG_INIT_AS_TARGET, params, {
      timeoutMs, logSummary: `TgInitAsTarget (mode=0x${mode.toString(16)}, SAK=0x${mifareParams[5].toString(16)})`, category: 'emulation',
    });
    if (!r.length) throw new PN532Error('Empty TgInitAsTarget response');
    return { mode: r[0], initiatorCmd: r.slice(1) };
  }

  async tgSetGeneralBytes(gb) {
    const r = await this.sendCommand(CMD_TG_SET_GENERAL_BYTES, gb, { category: 'emulation' });
    return r[0] || 0;
  }

  async tgGetData(timeoutMs = 2000) {
    const r = await this.sendCommand(CMD_TG_GET_DATA, new Uint8Array(0), { timeoutMs, category: 'emulation' });
    if (!r.length) throw new PN532Error('Empty TgGetData response');
    return { status: r[0] & 0x3F, data: r.slice(1) };
  }

  async tgSetData(data, timeoutMs = 2000) {
    const r = await this.sendCommand(CMD_TG_SET_DATA, data, {
      timeoutMs, logSummary: `TgSetData (${fmtHex(data.slice(0, 8))}${data.length > 8 ? '…' : ''})`, category: 'emulation',
    });
    return r.length ? (r[0] & 0x3F) : 0;
  }

  async tgSetMetaData(data, timeoutMs = 2000) {
    const r = await this.sendCommand(CMD_TG_SET_META_DATA, data, { timeoutMs, category: 'emulation' });
    return r.length ? (r[0] & 0x3F) : 0;
  }

  async tgGetInitiatorCommand(timeoutMs = 2000) {
    const r = await this.sendCommand(CMD_TG_GET_INITIATOR_COMMAND, new Uint8Array(0), { timeoutMs, category: 'emulation' });
    if (!r.length) throw new PN532Error('Empty TgGetInitiatorCommand response');
    return { status: r[0] & 0x3F, data: r.slice(1) };
  }

  async tgResponseToInitiator(data, timeoutMs = 2000) {
    const r = await this.sendCommand(CMD_TG_RESPONSE_TO_INITIATOR, data, { timeoutMs, category: 'emulation' });
    return r.length ? (r[0] & 0x3F) : 0;
  }

  async tgGetTargetStatus() {
    const r = await this.sendCommand(CMD_TG_GET_TARGET_STATUS, new Uint8Array(0), { category: 'emulation' });
    if (r.length < 2) throw new PN532Error('Short TgGetTargetStatus response');
    return { state: r[0], brRx: (r[1] >> 4) & 0x07, brTx: r[1] & 0x07 };
  }
}

/**
 * Classify serial / WebUSB / PN532 handshake failures into actionable hardware diagnostics
 * (Linux brltty / simple_nfc port hijack on 1a86:7523, charge-only USB-C cables, Android OTG WebUSB,
 * desktop kernel driver claims, Teyleten V2.0 vs red 2-switch breakout wiring, and NULLLAB SW1 DIP state).
 */
export function diagnoseConnectionFailure(err, {
  transportMode = 'webserial',
  boardProfile = null,
  usbInfo = null,
  userAgent = (typeof navigator !== 'undefined' ? navigator.userAgent : ''),
  webSerialSupported = false,
  webUsbSupported = false,
} = {}) {
  const msg = String((err && err.message) || err || '').trim();
  const errName = String((err && err.name) || '');
  const lower = `${errName} ${msg}`.toLowerCase();
  const ua = String(userAgent || '').toLowerCase();
  const isLinux = ua.includes('linux') && !ua.includes('android');
  const isAndroid = ua.includes('android');
  const isWindows = ua.includes('windows');
  const vid = String((usbInfo && usbInfo.vid) || (boardProfile && boardProfile.vid) || '').toLowerCase();
  const pid = String((usbInfo && usbInfo.pid) || (boardProfile && boardProfile.pid) || '').toLowerCase();
  const isCh340 = (vid === '1a86' && (pid === '7523' || pid === '5523')) || Boolean(boardProfile && boardProfile.isTeyleten);
  const isNulllab = (vid === '1a86' && pid === '55d3') || Boolean(boardProfile && boardProfile.isNulllab);

  // 1. Android browser attempting Web Serial (unsupported on Android Chrome)
  if (isAndroid && transportMode === 'webserial' && !webSerialSupported && webUsbSupported) {
    return {
      category: 'android_use_webusb',
      title: 'Android OTG Detected — Switch Transport to WebUSB',
      summary: 'Chrome on Android does not expose the Web Serial API over USB OTG, but supports direct WebUSB drivers for Teyleten (CH340E) and NULLLAB (CH343P).',
      hints: [
        'Switch the connection mode to WebUSB (Android OTG / Direct USB) and tap Connect.',
        'Confirm your USB-C or Micro-USB OTG adapter is firmly seated in the phone port.',
      ],
      suggestTransport: 'webusb',
    };
  }

  // 2. Device picker empty / cancelled / no serial port enumerated
  if (
    errName === 'NotFoundError'
    || lower.includes('no serial port')
    || lower.includes('no port selected')
    || lower.includes('no usb device selected')
    || lower.includes('no device selected')
  ) {
    const hints = [
      'Verify you are using a USB data cable — charge-only USB-C / Micro-USB cables omit D+/D- data lines so the reader never enumerates.',
    ];
    if (isAndroid) {
      hints.push('Verify USB OTG is enabled on your Android phone and use WebUSB mode with the bundled OTG adapter.');
    }
    if (isWindows) {
      hints.push('If no COM port appears in Device Manager for a Teyleten CH340E (1a86:7523) or NULLLAB CH343P (1a86:55d3), install the WCH CH341SER / CH343SER driver or connect via WebUSB.');
    }
    if (isLinux) {
      hints.push('Run lsusb to confirm 1a86:7523 (Teyleten CH340E) or 1a86:55d3 (NULLLAB CH343P) is visible. If ch341.ko is absent (SteamOS / handhelds), switch to WebUSB.');
    }
    return {
      category: 'no_device_enumerated',
      title: 'No USB PN532 Device Selected or Enumerated',
      summary: msg || 'The browser or OS did not see an selected PN532 USB interface.',
      hints,
      suggestTransport: (!isWindows && webUsbSupported && transportMode === 'webserial') ? 'webusb' : '',
    };
  }

  // 3. Port busy / permission denied / kernel driver claimed interface
  if (
    errName === 'NetworkError'
    || errName === 'SecurityError'
    || lower.includes('failed to open')
    || lower.includes('access denied')
    || lower.includes('permission denied')
    || lower.includes('unable to claim interface')
    || lower.includes('busy')
  ) {
    if (transportMode === 'webusb' && !isAndroid && lower.includes('claim interface')) {
      return {
        category: 'webusb_claimed_by_os',
        title: 'USB Interface Claimed by OS Serial Driver',
        summary: 'Your desktop OS kernel VCP driver (ch341 / cdc_acm / usbser) already owns this USB interface, blocking direct WebUSB claiming.',
        hints: [
          webSerialSupported
            ? 'On desktop Chrome/Edge, switch transport to Web Serial (Direct USB) to use the OS COM / tty port directly.'
            : 'Use the local Python Bridge on desktop, or unload the conflicting kernel module if testing raw WebUSB.',
          isLinux && isCh340
            ? 'On Ubuntu/Debian Linux, check whether brltty hijacked 1a86:7523: sudo systemctl mask --now brltty.path brltty.service'
            : 'Close any other open serial monitor, Arduino IDE, Zaparoo, or background Field532 tab.',
        ],
        suggestTransport: webSerialSupported ? 'webserial' : '',
      };
    }

    const hints = [];
    if (isLinux) {
      hints.push('Ubuntu/Debian brltty hijack: brltty udev rules frequently grab WCH CH340E (1a86:7523) readers as Braille displays. Fix with: sudo systemctl mask --now brltty.path brltty.service');
      hints.push('Check serial permissions (sudo usermod -aG dialout $USER, then re-login) and stop Batocera simple_nfc or ModemManager if active.');
    } else {
      hints.push('Close any other app holding the COM/serial port (Arduino Serial Monitor, PuTTY, Zaparoo Core, Proxmark/libnfc CLI, or another browser window).');
    }
    return {
      category: 'port_busy_or_permission',
      title: 'USB Port Busy or Permission Blocked',
      summary: msg || 'The serial or USB device could not be opened exclusively.',
      hints,
      suggestTransport: (transportMode === 'webserial' && isAndroid && webUsbSupported) ? 'webusb' : '',
    };
  }

  // 4. Port opened, but PN532 did not return ACK / valid HSU response frame
  if (lower.includes('timeout waiting for pn532') || lower.includes('nack') || lower.includes('response start code')) {
    const hints = [];
    if (isCh340) {
      hints.push('Teyleten V2.0 USB-C PCB (CH340E 1a86:7523): On Linux, ensure brltty is disabled (it steals incoming ACK bytes from /dev/ttyUSB0), and connect directly rather than through an unpowered USB hub.');
      hints.push('Red 2-Switch PN532 Breakout + External CH340G Dongle: Verify TXD and RXD are crossed (TXD -> RXD, RXD -> TXD) and both DIP switches are OFF [SEL0=L, SEL1=L] for HSU mode before power-up.');
    } else if (isNulllab) {
      hints.push('NULLLAB PN532 USB-C (CH343P 1a86:55d3): Verify onboard DIP switch SW1 has both switches OFF [0, 0] (HSU mode), then unplug and replug USB-C so the PN532 latches HSU on reset.');
    } else {
      hints.push('Verify the PN532 board is strapped for HSU / UART mode (I0=0, I1=0) prior to power-on — changing DIP switches without power-cycling does not switch the PN532 host bus.');
      hints.push('If using a separate USB-TTL adapter, confirm TXD <-> RXD crossover and common GND.');
    }
    return {
      category: 'no_pn532_ack',
      title: 'USB Bridge Opened, but PN532 Did Not Respond on HSU',
      summary: msg,
      hints,
      suggestTransport: '',
    };
  }

  return {
    category: 'generic_connection_error',
    title: 'PN532 Connection Failed',
    summary: msg || 'Unable to initialize PN532 connection.',
    hints: [
      'Unplug and replug the USB cable (confirming it is a data-capable cable) and click Connect again.',
    ],
    suggestTransport: '',
  };
}
