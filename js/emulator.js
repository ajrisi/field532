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

  /**
   * Build NFC Forum Type 3 (FeliCa) 16-byte block map:
   *   Block 0 = Attribute Information Block (Ver 1.0, Nbr=4, Nbw=1, Nmaxb, RWFlag, Ln, Checksum)
   *   Blocks 1..N = NDEF message bytes padded to 16-byte blocks
   */
  buildFelicaBlocks() {
    const ln = this.ndefBytes.length;
    const dataBlocks = Math.max(1, Math.ceil(ln / 16));
    const nmaxb = Math.max(16, dataBlocks + 4);
    const aib = new Uint8Array(16);
    aib[0] = 0x10; // Mapping v1.0
    aib[1] = 0x04; // Nbr (max blocks per Check)
    aib[2] = 0x01; // Nbw (max blocks per Update)
    aib[3] = (nmaxb >> 8) & 0xFF;
    aib[4] = nmaxb & 0xFF;
    aib[9] = 0x00; // WriteF = finished
    aib[10] = this.writable ? 0x01 : 0x00; // RWFlag
    aib[11] = (ln >> 16) & 0xFF;
    aib[12] = (ln >> 8) & 0xFF;
    aib[13] = ln & 0xFF;
    let sum = 0;
    for (let i = 0; i < 14; i++) sum += aib[i];
    aib[14] = (sum >> 8) & 0xFF;
    aib[15] = sum & 0xFF;

    const blocks = [aib];
    for (let i = 0; i < nmaxb; i++) {
      const blk = new Uint8Array(16);
      const off = i * 16;
      if (off < ln) blk.set(this.ndefBytes.slice(off, Math.min(ln, off + 16)), 0);
      blocks.push(blk);
    }
    return blocks;
  }

  /**
   * Handle raw FeliCa Target commands (Request Service 0x02, Check 0x06, Update 0x08, Request System Code 0x0C)
   * received via PN532 TgGetInitiatorCommand (0x88) and answered via TgResponseToInitiator (0x90).
   */
  handleFelicaCommand(rawCmd) {
    if (!rawCmd || rawCmd.length < 2) return null;
    // Strip optional leading length byte if present
    const cmd = (rawCmd[0] === rawCmd.length && rawCmd.length >= 10) ? rawCmd.slice(1) : rawCmd;
    const code = cmd[0];
    const idm = this.felicaIdm;

    // 0x0C Request System Code -> 0x0D IDm 0x01 0x12 0xFC (NFC Forum Type 3 NDEF)
    if (code === 0x0C) {
      const body = concatBytes(new Uint8Array([0x0D]), idm, new Uint8Array([0x01, 0x12, 0xFC]));
      const frame = concatBytes(new Uint8Array([body.length + 1]), body);
      this.drv.log.add('Emulation (FeliCa): Request System Code -> 0x12FC (NDEF Type 3)', { level: 'emu', category: 'emulation', tx: cmd, rx: frame });
      return frame;
    }

    // 0x02 Request Service -> 0x03 IDm nodeCount [00 00 ...]
    if (code === 0x02 && cmd.length >= 10) {
      const n = cmd[9];
      const versions = new Uint8Array(n * 2); // 0x0000 = service exists
      const body = concatBytes(new Uint8Array([0x03]), idm, new Uint8Array([n]), versions);
      const frame = concatBytes(new Uint8Array([body.length + 1]), body);
      this.drv.log.add(`Emulation (FeliCa): Request Service (${n} node(s))`, { level: 'emu', category: 'emulation', tx: cmd, rx: frame });
      return frame;
    }

    // 0x06 Check (Read Without Encryption)
    if (code === 0x06 && cmd.length >= 13) {
      const numServices = cmd[9];
      let pos = 10 + numServices * 2;
      if (pos >= cmd.length) return null;
      const numBlocks = cmd[pos++];
      const blockNums = [];
      for (let i = 0; i < numBlocks && pos < cmd.length; i++) {
        const b0 = cmd[pos++];
        if (b0 & 0x80) {
          // 2-byte block list element
          if (pos >= cmd.length) break;
          blockNums.push(cmd[pos++]);
        } else {
          // 3-byte block list element (little-endian block number)
          if (pos + 1 >= cmd.length) break;
          blockNums.push(cmd[pos] | (cmd[pos + 1] << 8));
          pos += 2;
        }
      }
      const blocks = this.buildFelicaBlocks();
      const outChunks = [];
      for (const bn of blockNums) {
        outChunks.push(bn < blocks.length ? blocks[bn] : new Uint8Array(16));
      }
      const body = concatBytes(new Uint8Array([0x07]), idm, new Uint8Array([0x00, 0x00, blockNums.length]), ...outChunks);
      const frame = concatBytes(new Uint8Array([body.length + 1]), body);
      this.drv.log.add(`Emulation (FeliCa): Check (${blockNums.length} block(s): [${blockNums.join(',')}])`, { level: 'emu', category: 'emulation', tx: cmd, rx: frame });
      return frame;
    }

    // 0x08 Update (Write Without Encryption)
    if (code === 0x08 && cmd.length >= 13) {
      if (!this.writable) {
        const body = concatBytes(new Uint8Array([0x09]), idm, new Uint8Array([0xFF, 0xA6]));
        return concatBytes(new Uint8Array([body.length + 1]), body);
      }
      const numServices = cmd[9];
      let pos = 10 + numServices * 2;
      if (pos >= cmd.length) return null;
      const numBlocks = cmd[pos++];
      const blockNums = [];
      for (let i = 0; i < numBlocks && pos < cmd.length; i++) {
        const b0 = cmd[pos++];
        if (b0 & 0x80) {
          if (pos >= cmd.length) break;
          blockNums.push(cmd[pos++]);
        } else {
          if (pos + 1 >= cmd.length) break;
          blockNums.push(cmd[pos] | (cmd[pos + 1] << 8));
          pos += 2;
        }
      }
      const blocks = this.buildFelicaBlocks();
      let newLn = this.ndefBytes.length;
      for (let i = 0; i < blockNums.length && pos + 16 <= cmd.length; i++) {
        const bn = blockNums[i];
        const blkData = cmd.slice(pos, pos + 16);
        pos += 16;
        if (bn === 0) {
          newLn = (blkData[11] << 16) | (blkData[12] << 8) | blkData[13];
        } else if (bn < blocks.length) {
          blocks[bn] = blkData;
        }
      }
      const flat = concatBytes(...blocks.slice(1));
      this.ndefBytes = flat.slice(0, Math.min(flat.length, newLn));
      const body = concatBytes(new Uint8Array([0x09]), idm, new Uint8Array([0x00, 0x00]));
      const frame = concatBytes(new Uint8Array([body.length + 1]), body);
      this.drv.log.add(`Emulation (FeliCa): Update (${blockNums.length} block(s), NDEF=${this.ndefBytes.length}B)`, { level: 'emu', category: 'emulation', tx: cmd, rx: frame });
      return frame;
    }

    return null;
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
    const felicaParams = concatBytes(this.felicaIdm, this.felicaPmm, new Uint8Array([0x12, 0xFC]));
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
        if (this.protocol === 'felica') {
          let res;
          try { res = await this.drv.tgGetInitiatorCommand(1500); } catch { break; }
          if (res.status !== 0) break;
          this.apduCount++;
          const reply = this.handleFelicaCommand(res.data);
          this._emit();
          if (!reply) break;
          try {
            const st2 = await this.drv.tgResponseToInitiator(reply, 1500);
            if (st2 !== 0) break;
          } catch { break; }
        } else {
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

// =============================================================================
// STATEFUL VIRTUAL SECURITY KEY EMULATOR (FIDO2 / U2F P-256 OVER ISO 14443-4)
// =============================================================================

const FIDO_U2F_AID = parseHex('A0000006472F0001');
const U2F_V2_ASCII = new TextEncoder().encode('U2F_V2');

function p256RawSigToDer(raw64) {
  const encodeInt = (bytes32) => {
    let i = 0;
    while (i < bytes32.length - 1 && bytes32[i] === 0x00) i++;
    let slice = bytes32.slice(i);
    if (slice[0] & 0x80) slice = concatBytes(new Uint8Array([0x00]), slice);
    return concatBytes(new Uint8Array([0x02, slice.length]), slice);
  };
  const r = encodeInt(raw64.slice(0, 32));
  const s = encodeInt(raw64.slice(32, 64));
  return concatBytes(new Uint8Array([0x30, r.length + s.length]), r, s);
}

// Minimal DER self-signed X.509 v1 stub carrying a 65-byte uncompressed P-256 SPKI
function buildMinimalU2fAttestationCert(pubKey65) {
  const spkiPrefix = parseHex('3059301306072A8648CE3D020106082A8648CE3D030107034200');
  const spki = concatBytes(spkiPrefix, pubKey65);
  const tbsInner = concatBytes(
    parseHex('020101'), // serial=1
    parseHex('300A06082A8648CE3D040302'), // ecdsa-with-SHA256
    parseHex('30133111300F06035504030C084669656C64353332'), // CN=Field532
    parseHex('301E170D3236303130313030303030305A170D3336303130313030303030305A'), // validity
    parseHex('30133111300F06035504030C084669656C64353332'), // CN=Field532
    spki,
  );
  const derLen = (n) => (n < 0x80 ? new Uint8Array([n]) : new Uint8Array([0x81, n]));
  const tbs = concatBytes(new Uint8Array([0x30]), derLen(tbsInner.length), tbsInner);
  const sigAlg = parseHex('300A06082A8648CE3D040302');
  const fakeSig = parseHex('0304003000'); // minimal BIT STRING stub for dev/lab attestation
  const certBody = concatBytes(tbs, sigAlg, fakeSig);
  return concatBytes(new Uint8Array([0x30]), derLen(certBody.length), certBody);
}

export class VirtualFido2KeyEmulator {
  constructor(driver) {
    this.drv = driver;
    this.running = false;
    this._stopRequested = false;
    this.uid3 = new Uint8Array([0xF1, 0xD0, 0x02]);
    this.credentials = new Map(); // keyHandleHex -> { keyHandle, keyPair, pubKey65, appParamHex, counter }
    this.tapCount = 0;
    this.registerCount = 0;
    this.authCount = 0;
    this.lastEvent = 'Idle';
    this._loopPromise = null;
    this.onUpdate = null;
  }

  status() {
    return {
      running: this.running,
      uid: '08 ' + fmtHex(this.uid3),
      credentialCount: this.credentials.size,
      tapCount: this.tapCount,
      registerCount: this.registerCount,
      authCount: this.authCount,
      lastEvent: this.lastEvent,
    };
  }

  _emit() {
    if (this.onUpdate) this.onUpdate(this.status());
  }

  clearCredentials() {
    this.credentials.clear();
    this.registerCount = 0;
    this.authCount = 0;
    this.lastEvent = 'Cleared virtual FIDO2/U2F credentials';
    this._emit();
  }

  async _generateP256() {
    const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    return { keyPair: kp, pubKey65: rawPub };
  }

  async _signP256Der(privateKey, msg) {
    const rawSig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, msg));
    return p256RawSigToDer(rawSig);
  }

  async handleApdu(apdu, state = { selected: false }) {
    if (!apdu || apdu.length < 4) return new Uint8Array([0x6F, 0x00]);
    const [, ins, p1] = apdu;

    // Parse short or extended Lc data
    let data = new Uint8Array(0);
    if (apdu.length > 5) {
      if (apdu[4] === 0x00 && apdu.length >= 7) {
        const lc = (apdu[5] << 8) | apdu[6];
        data = apdu.slice(7, 7 + lc);
      } else {
        const lc = apdu[4];
        data = apdu.slice(5, 5 + lc);
      }
    }

    // SELECT FIDO/U2F AID (A0000006472F0001)
    if (ins === 0xA4 && p1 === 0x04) {
      if (equalBytes(data, FIDO_U2F_AID)) {
        state.selected = true;
        this.lastEvent = 'Reader selected FIDO2 / U2F Applet (U2F_V2)';
        const resp = concatBytes(U2F_V2_ASCII, new Uint8Array([0x90, 0x00]));
        this.drv?.log?.add('Virtual FIDO2/U2F: SELECT AID -> U2F_V2', { level: 'emu', category: 'emulation', tx: apdu, rx: resp });
        return resp;
      }
      return new Uint8Array([0x6A, 0x82]);
    }

    // U2F_VERSION (0x03)
    if (ins === 0x03) {
      return concatBytes(U2F_V2_ASCII, new Uint8Array([0x90, 0x00]));
    }

    // U2F_REGISTER (0x01): data = challenge(32) || appParam(32)
    if (ins === 0x01) {
      if (data.length < 64) return new Uint8Array([0x67, 0x00]);
      const challenge = data.slice(0, 32);
      const appParam = data.slice(32, 64);
      const { keyPair, pubKey65 } = await this._generateP256();
      const keyHandle = crypto.getRandomValues(new Uint8Array(32));
      const khHex = fmtHex(keyHandle).replace(/\s+/g, '');
      this.credentials.set(khHex, { keyHandle, keyPair, pubKey65, appParamHex: fmtHex(appParam).replace(/\s+/g, ''), counter: 0 });
      const certDer = buildMinimalU2fAttestationCert(pubKey65);
      const sigInput = concatBytes(new Uint8Array([0x00]), appParam, challenge, keyHandle, pubKey65);
      const sigDer = await this._signP256Der(keyPair.privateKey, sigInput);
      this.registerCount++;
      this.lastEvent = `U2F_REGISTER succeeded (Handle ${khHex.slice(0, 12)}...)`;
      const resp = concatBytes(new Uint8Array([0x05]), pubKey65, new Uint8Array([keyHandle.length]), keyHandle, certDer, sigDer, new Uint8Array([0x90, 0x00]));
      this.drv?.log?.add(`Virtual FIDO2/U2F: U2F_REGISTER -> P-256 credential #${this.credentials.size}`, { level: 'emu', category: 'emulation', tx: apdu, rx: resp });
      return resp;
    }

    // U2F_AUTHENTICATE (0x02): data = challenge(32) || appParam(32) || khLen(1) || keyHandle
    if (ins === 0x02) {
      if (data.length < 66) return new Uint8Array([0x67, 0x00]);
      const challenge = data.slice(0, 32);
      const appParam = data.slice(32, 64);
      const khLen = data[64];
      const kh = data.slice(65, 65 + khLen);
      const khHex = fmtHex(kh).replace(/\s+/g, '');
      const cred = this.credentials.get(khHex);
      if (!cred) return new Uint8Array([0x6A, 0x80]); // Invalid key handle
      if (p1 === 0x07) return new Uint8Array([0x69, 0x85]); // Check-only: recognized, needs user presence
      cred.counter = (cred.counter + 1) >>> 0;
      const ctr4 = new Uint8Array([(cred.counter >>> 24) & 0xFF, (cred.counter >>> 16) & 0xFF, (cred.counter >>> 8) & 0xFF, cred.counter & 0xFF]);
      const sigInput = concatBytes(appParam, new Uint8Array([0x01]), ctr4, challenge);
      const sigDer = await this._signP256Der(cred.keyPair.privateKey, sigInput);
      this.authCount++;
      this.lastEvent = `U2F_AUTHENTICATE #${cred.counter} signed (P-256)`;
      const resp = concatBytes(new Uint8Array([0x01]), ctr4, sigDer, new Uint8Array([0x90, 0x00]));
      this.drv?.log?.add(`Virtual FIDO2/U2F: U2F_AUTHENTICATE (counter=${cred.counter})`, { level: 'emu', category: 'emulation', tx: apdu, rx: resp });
      return resp;
    }

    return new Uint8Array([0x6D, 0x00]);
  }

  /**
   * Run a local offline U2F SELECT -> REGISTER -> AUTHENTICATE self-test using WebCrypto P-256.
   */
  async selfTestRegisterAndAuth() {
    const state = { selected: false };
    const sel = await this.handleApdu(concatBytes(parseHex('00A4040008'), FIDO_U2F_AID, new Uint8Array([0x00])), state);
    const ch = crypto.getRandomValues(new Uint8Array(32));
    const app = crypto.getRandomValues(new Uint8Array(32));
    const regApdu = concatBytes(new Uint8Array([0x00, 0x01, 0x03, 0x00, 64]), ch, app);
    const regResp = await this.handleApdu(regApdu, state);
    const khLen = regResp[66];
    const kh = regResp.slice(67, 67 + khLen);
    const authApdu = concatBytes(new Uint8Array([0x00, 0x02, 0x03, 0x00, 65 + khLen]), ch, app, new Uint8Array([khLen]), kh);
    const authResp = await this.handleApdu(authApdu, state);
    this._emit();
    return {
      selectOk: sel[sel.length - 2] === 0x90 && sel[sel.length - 1] === 0x00,
      registerOk: regResp[0] === 0x05 && regResp[regResp.length - 2] === 0x90,
      authOk: authResp[0] === 0x01 && authResp[authResp.length - 2] === 0x90,
      keyHandleHex: fmtHex(kh).replace(/\s+/g, ''),
      counter: ((authResp[1] << 24) | (authResp[2] << 16) | (authResp[3] << 8) | authResp[4]) >>> 0,
    };
  }

  async start({ uidHex = 'F1D002' } = {}) {
    if (this.running) await this.stop();
    const raw = uidHex ? parseHex(uidHex) : new Uint8Array([0xF1, 0xD0, 0x02]);
    this.uid3 = raw.length >= 3 ? raw.slice(-3) : concatBytes(new Uint8Array(3 - raw.length), raw);
    this._stopRequested = false;
    this.running = true;
    this.lastEvent = 'Waiting for FIDO2 / U2F reader (tap phone or security-key prompt)...';
    this.drv.log.add(`Started Virtual FIDO2/U2F Security Key emulation (UID=08 ${fmtHex(this.uid3)})`, { level: 'emu', category: 'emulation' });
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
    this.drv.log.add('Stopped Virtual FIDO2/U2F Security Key emulation', { level: 'emu', category: 'emulation' });
    this._emit();
    return this.status();
  }

  async _loop() {
    const mifareParams = concatBytes(new Uint8Array([0x04, 0x00]), this.uid3, new Uint8Array([0x20]));
    while (!this._stopRequested && this.drv.connected) {
      try {
        await this.drv.tgInitAsTarget({ mode: 0x05, mifareParams, timeoutMs: 1500 });
      } catch {
        continue;
      }
      if (this._stopRequested) break;
      this.tapCount++;
      this.lastEvent = `FIDO2/U2F reader connected (session #${this.tapCount})`;
      this._emit();
      const state = { selected: false };
      while (!this._stopRequested) {
        let res;
        try { res = await this.drv.tgGetData(1500); } catch { break; }
        if (res.status !== 0) break;
        const reply = await this.handleApdu(res.data, state);
        this._emit();
        try {
          const st2 = await this.drv.tgSetData(reply, 1500);
          if (st2 !== 0) break;
        } catch { break; }
      }
    }
    this.running = false;
    this._emit();
  }
}
