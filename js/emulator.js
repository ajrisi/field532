// NFC Forum Type 4 Tag Card Emulator (Read-Then-Emulate via TgInitAsTarget / TgGetData / TgSetData)

import { fmtHex, parseHex, concatBytes, equalBytes } from './constants.js';

const NDEF_APP_AID = parseHex('D2760000850101');

export class CardEmulator {
  constructor(driver) {
    this.drv = driver;
    this.running = false;
    this._stopRequested = false;
    this.ndefBytes = new Uint8Array(0);
    this.protocol = 'type4'; // 'type4' | 'felica'
    this.uid3 = new Uint8Array([0x12, 0x34, 0x56]);
    this.felicaIdm = parseHex('01FEA2A3A4A5A6A7');
    this.felicaPmm = parseHex('C0C1C2C3C4C5C6C7');
    this.writable = false;
    this.tapCount = 0;
    this.apduCount = 0;
    this.lastEvent = 'Idle';
    this._loopPromise = null;
    this.onUpdate = null;
    this.onTapComplete = null;
  }

  buildCcFile() {
    const maxLen = Math.max(256, this.ndefBytes.length + 64);
    const writePerm = this.writable ? 0x00 : 0xFF;
    return new Uint8Array([
      0x00, 0x0F, // CCLEN = 15
      0x20,       // Mapping v2.0
      0x00, 0x3B, // MLe
      0x00, 0x34, // MLc
      0x04, 0x06, // NDEF File Control TLV
      0xE1, 0x04, // File ID
      (maxLen >> 8) & 0xFF, maxLen & 0xFF,
      0x00,       // Read open
      writePerm,  // Write perm
    ]);
  }

  buildNdefFile() {
    const ln = this.ndefBytes.length;
    return concatBytes(new Uint8Array([(ln >> 8) & 0xFF, ln & 0xFF]), this.ndefBytes);
  }

  handleApdu(apdu, state) {
    if (!apdu || apdu.length < 4) return new Uint8Array([0x6F, 0x00]);
    const [, ins, p1, p2] = apdu;

    // SELECT (0xA4)
    if (ins === 0xA4) {
      const lc = apdu.length > 4 ? apdu[4] : 0;
      const data = apdu.slice(5, 5 + lc);
      if (p1 === 0x04 && equalBytes(data, NDEF_APP_AID)) {
        state.selected = 'app';
        this.drv.log.add('Emulation: Reader selected NDEF Application', { level: 'emu', category: 'emulation', tx: apdu, rx: new Uint8Array([0x90, 0x00]) });
        return new Uint8Array([0x90, 0x00]);
      }
      if (p1 === 0x00 && data.length === 2 && data[0] === 0xE1 && data[1] === 0x03) {
        state.selected = 'cc';
        this.drv.log.add('Emulation: Reader selected Capability Container (E103)', { level: 'emu', category: 'emulation', tx: apdu, rx: new Uint8Array([0x90, 0x00]) });
        return new Uint8Array([0x90, 0x00]);
      }
      if (p1 === 0x00 && data.length === 2 && data[0] === 0xE1 && data[1] === 0x04) {
        state.selected = 'ndef';
        this.drv.log.add('Emulation: Reader selected NDEF File (E104)', { level: 'emu', category: 'emulation', tx: apdu, rx: new Uint8Array([0x90, 0x00]) });
        return new Uint8Array([0x90, 0x00]);
      }
      return new Uint8Array([0x6A, 0x82]);
    }

    // READ BINARY (0xB0)
    if (ins === 0xB0) {
      const off = (p1 << 8) | p2;
      const le = (apdu.length > 4 && apdu[4] !== 0) ? apdu[4] : 256;
      const src = state.selected === 'cc' ? this.buildCcFile() : this.buildNdefFile();
      const chunk = src.slice(off, off + le);
      const resp = concatBytes(chunk, new Uint8Array([0x90, 0x00]));
      this.drv.log.add(`Emulation: READ BINARY (${state.selected}, offset=${off}, len=${chunk.length})`, {
        level: 'emu', category: 'emulation', tx: apdu, rx: resp,
      });
      return resp;
    }

    // UPDATE BINARY (0xD6)
    if (ins === 0xD6) {
      if (!this.writable || state.selected !== 'ndef') return new Uint8Array([0x69, 0x82]);
      const off = (p1 << 8) | p2;
      const lc = apdu.length > 4 ? apdu[4] : 0;
      const data = apdu.slice(5, 5 + lc);
      const cur = this.buildNdefFile();
      const out = new Uint8Array(Math.max(cur.length, off + data.length));
      out.set(cur);
      out.set(data, off);
      if (out.length >= 2) {
        const nlen = (out[0] << 8) | out[1];
        if (nlen > 0 && out.length >= 2 + nlen) this.ndefBytes = out.slice(2, 2 + nlen);
      }
      this.drv.log.add(`Emulation: UPDATE BINARY (offset=${off}, len=${data.length})`, {
        level: 'emu', category: 'emulation', tx: apdu, rx: new Uint8Array([0x90, 0x00]),
      });
      return new Uint8Array([0x90, 0x00]);
    }

    return new Uint8Array([0x6D, 0x00]);
  }

  status() {
    return {
      running: this.running,
      protocol: this.protocol,
      uid: this.protocol === 'felica' ? fmtHex(this.felicaIdm) : ('08 ' + fmtHex(this.uid3)),
      ndefBytes: this.ndefBytes.length,
      writable: this.writable,
      tapCount: this.tapCount,
      apduCount: this.apduCount,
      lastEvent: this.lastEvent,
    };
  }

  _emit() {
    if (this.onUpdate) this.onUpdate(this.status());
  }

  async start(ndefBytes, { protocol = 'type4', uidHex = '123456', felicaIdmHex = '01FEA2A3A4A5A6A7', felicaPmmHex = 'C0C1C2C3C4C5C6C7', writable = false } = {}) {
    if (this.running) await this.stop();
    this.protocol = protocol;
    this.ndefBytes = ndefBytes || new Uint8Array(0);
    const raw = uidHex ? parseHex(uidHex) : new Uint8Array([0x12, 0x34, 0x56]);
    this.uid3 = raw.length >= 3 ? raw.slice(-3) : concatBytes(new Uint8Array(3 - raw.length), raw);
    const idm = parseHex(felicaIdmHex || '01FEA2A3A4A5A6A7');
    const pmm = parseHex(felicaPmmHex || 'C0C1C2C3C4C5C6C7');
    this.felicaIdm = idm.length === 8 ? idm : parseHex('01FEA2A3A4A5A6A7');
    this.felicaPmm = pmm.length === 8 ? pmm : parseHex('C0C1C2C3C4C5C6C7');
    this.writable = writable;
    this.tapCount = 0;
    this.apduCount = 0;
    this.lastEvent = protocol === 'felica'
      ? `Emulating FeliCa IDm ${fmtHex(this.felicaIdm)}...`
      : 'Waiting for an NFC reader (tap your phone to the PN532)...';
    this._stopRequested = false;
    this.running = true;
    this.drv.log.add(
      protocol === 'felica'
        ? `Started FeliCa Target emulation (IDm=${fmtHex(this.felicaIdm)}, PMm=${fmtHex(this.felicaPmm)})`
        : `Started Type 4 Tag emulation (${this.ndefBytes.length}B NDEF, UID=08 ${fmtHex(this.uid3)}, writable=${writable})`,
      { level: 'emu', category: 'emulation' },
    );
    this._emit();
    this._loopPromise = this._loop();
    return this.status();
  }

  async stop() {
    this._stopRequested = true;
    try { await this.drv.sendAck(); } catch {}
    if (this._loopPromise) {
      await this._loopPromise.catch(() => {});
      this._loopPromise = null;
    }
    this.running = false;
    this.lastEvent = 'Stopped';
    this.drv.log.add('Stopped card emulation', { level: 'emu', category: 'emulation' });
    this._emit();
    return this.status();
  }

  async _loop() {
    const mifareParams = concatBytes(new Uint8Array([0x04, 0x00]), this.uid3, new Uint8Array([0x20]));
    const felicaParams = concatBytes(this.felicaIdm, this.felicaPmm, new Uint8Array([0xFF, 0xFF]));
    const mode = this.protocol === 'felica' ? 0x00 : 0x05;
    while (!this._stopRequested && this.drv.connected) {
      try {
        await this.drv.tgInitAsTarget({ mode, mifareParams, felicaParams, timeoutMs: 1500 });
      } catch {
        continue;
      }
      if (this._stopRequested) break;
      this.tapCount++;
      this.lastEvent = `Reader connected (session #${this.tapCount})`;
      this._emit();
      const state = { selected: null };
      while (!this._stopRequested) {
        let res;
        try { res = await this.drv.tgGetData(1500); } catch { break; }
        if (res.status !== 0) break;
        this.apduCount++;
        const reply = this.handleApdu(res.data, state);
        this._emit();
        try {
          const st2 = await this.drv.tgSetData(reply, 1500);
          if (st2 !== 0) break;
        } catch { break; }
      }
      if (!this._stopRequested && typeof this.onTapComplete === 'function') {
        try {
          const nextNdef = this.onTapComplete(this.tapCount);
          if (nextNdef instanceof Uint8Array) this.ndefBytes = nextNdef;
        } catch {}
      }
    }
    this.running = false;
    this._emit();
  }
}
