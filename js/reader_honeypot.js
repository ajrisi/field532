// Field532 Reader Interrogator & Programmable APDU Honeypot (Card -> Reader Auditing)
// Uses PN532 TgInitAsTarget / TgGetData / TgSetData to capture and classify every command an external
// wall reader, door lock, kiosk, POS terminal, or smartphone sends when interrogating a card.
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, fmtHexCompact, parseHex, concatBytes } from './constants.js';

export const KNOWN_READER_AIDS = {
  D2760000850101: { name: 'NFC Forum Type 4 NDEF', category: 'NDEF' },
  '325041592E5359532E4444463031': { name: 'EMV 2PAY.SYS.DDF01 (Contactless PPSE)', category: 'Payment' },
  '315041592E5359532E4444463031': { name: 'EMV 1PAY.SYS.DDF01 (PSE)', category: 'Payment' },
  A0000000031010: { name: 'Visa Credit/Debit', category: 'Payment' },
  A0000000032010: { name: 'Visa Electron', category: 'Payment' },
  A0000000041010: { name: 'Mastercard Credit/Debit', category: 'Payment' },
  A0000000043060: { name: 'Maestro', category: 'Payment' },
  A00000002501: { name: 'American Express', category: 'Payment' },
  A0000001523010: { name: 'Discover / Diners', category: 'Payment' },
  A0000000651010: { name: 'JCB', category: 'Payment' },
  A0000003330101: { name: 'UnionPay', category: 'Payment' },
  A000000440000101: { name: 'HID iCLASS SEOS Access Control', category: 'Access Control' },
  A0000003820001: { name: 'HID / Legacy Physical Access', category: 'Access Control' },
  A00000085801010100000001: { name: 'Apple HomeKey (Wallet)', category: 'Access Control' },
  '4F53452E5641532E3031': { name: 'Apple VAS (Value Added Services)', category: 'Mobile Wallet' },
  A000000476D0000111: { name: 'Google Smart Tap', category: 'Mobile Wallet' },
  A0000006472F0001: { name: 'FIDO2 / CTAP2 / U2F Security Key', category: 'Security Key' },
  A000000308: { name: 'NIST SP 800-73 PIV Smartcard', category: 'Identity / Gov' },
  A000000308000010000100: { name: 'NIST PIV (Full 11-Byte AID)', category: 'Identity / Gov' },
  D27600012401: { name: 'OpenPGP Smartcard', category: 'Security Key' },
  A0000002471001: { name: 'ICAO 9303 ePassport (eMRTD)', category: 'Identity / Gov' },
  '315449432E494341': { name: 'Calypso Transit (1TIC.ICA)', category: 'Transit' },
  '334D54522E494341': { name: 'Calypso Transit (3MTR.ICA)', category: 'Transit' },
  A000000291A000000191: { name: 'Calypso / Intercode Transit', category: 'Transit' },
  D2760000850100: { name: 'MIFARE DESFire ISO Wrapped Master', category: 'DESFire' },
};

const DESFIRE_WRAPPED_INS = {
  0x60: 'DESFire GetVersion',
  0x5A: 'DESFire SelectApplication',
  0x6A: 'DESFire GetApplicationIDs',
  0x6F: 'DESFire GetFileIDs',
  0xF5: 'DESFire GetFileSettings',
  0x45: 'DESFire GetKeySettings',
  0x64: 'DESFire GetKeyVersion',
  0x6E: 'DESFire FreeMemory',
  0x0A: 'DESFire Authenticate (Legacy DES)',
  0x1A: 'DESFire AuthenticateISO (3DES)',
  0xAA: 'DESFire AuthenticateAES',
  0x71: 'DESFire AuthenticateEV2First',
  0x77: 'DESFire AuthenticateEV2NonFirst',
  0xBD: 'DESFire ReadData',
  0x6C: 'DESFire GetValue',
  0xAF: 'DESFire AdditionalFrame',
};

const ISO7816_INS_NAMES = {
  0xA4: 'SELECT',
  0xB0: 'READ BINARY',
  0xB2: 'READ RECORD',
  0xCA: 'GET DATA',
  0xCB: 'GET DATA (Extended)',
  0xD6: 'UPDATE BINARY',
  0x84: 'GET CHALLENGE',
  0x88: 'INTERNAL AUTHENTICATE',
  0x82: 'EXTERNAL AUTHENTICATE',
  0x20: 'VERIFY (PIN)',
  0xA8: 'GET PROCESSING OPTIONS (GPO)',
  0xC0: 'GET RESPONSE',
  0x10: 'CTAP2 / NFCCTAP_MSG',
};

/**
 * Decode & classify a raw APDU received from an interrogating NFC reader or phone.
 */
export function classifyIncomingApdu(apdu) {
  if (!apdu || !apdu.length) {
    return { insName: 'EMPTY', targetLabel: 'Empty frame', category: 'Unknown', aidHex: '', detail: '' };
  }
  const cla = apdu[0];
  const ins = apdu.length > 1 ? apdu[1] : 0;
  const p1 = apdu.length > 2 ? apdu[2] : 0;
  const p2 = apdu.length > 3 ? apdu[3] : 0;

  // DESFire ISO-7816 wrapped native command (CLA 0x90)
  if (cla === 0x90 && DESFIRE_WRAPPED_INS[ins]) {
    let detail = '';
    if (ins === 0x5A && apdu.length >= 8) {
      detail = `AID 0x${fmtHexCompact(apdu.slice(5, 8))}`;
    } else if ((ins === 0xAA || ins === 0x0A || ins === 0x1A || ins === 0x71) && apdu.length >= 6) {
      detail = `KeyNo 0x${apdu[5].toString(16).toUpperCase().padStart(2, '0')}`;
    }
    return {
      insName: DESFIRE_WRAPPED_INS[ins],
      targetLabel: detail ? `${DESFIRE_WRAPPED_INS[ins]} (${detail})` : DESFIRE_WRAPPED_INS[ins],
      category: 'DESFire',
      aidHex: ins === 0x5A && apdu.length >= 8 ? fmtHexCompact(apdu.slice(5, 8)) : '',
      detail,
    };
  }

  // ISO 7816-4 SELECT (0xA4)
  if (ins === 0xA4 && apdu.length >= 5) {
    const lc = apdu[4];
    const data = apdu.slice(5, 5 + lc);
    const dataHex = fmtHexCompact(data);
    if (p1 === 0x04) {
      // Exact or prefix match against known AIDs
      let match = KNOWN_READER_AIDS[dataHex] || null;
      if (!match) {
        for (const [k, info] of Object.entries(KNOWN_READER_AIDS)) {
          if (dataHex.startsWith(k) || k.startsWith(dataHex)) { match = info; break; }
        }
      }
      const ascii = Array.from(data, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '')).join('');
      return {
        insName: 'SELECT AID',
        targetLabel: match ? match.name : `Unknown AID (${dataHex}${ascii.length >= 4 ? ` "${ascii}"` : ''})`,
        category: match ? match.category : 'Custom / Proprietary',
        aidHex: dataHex,
        detail: ascii.length >= 4 ? `ASCII "${ascii}"` : `${lc}B AID`,
      };
    }
    if (p1 === 0x00 || p1 === 0x02) {
      const fidNames = { E103: 'NDEF Capability Container (E103)', E104: 'NDEF Data File (E104)', '011C': 'ePassport EF.CardAccess (011C)' };
      return {
        insName: 'SELECT FILE',
        targetLabel: fidNames[dataHex] || `File ID 0x${dataHex}`,
        category: fidNames[dataHex] ? 'NDEF' : 'ISO 7816-4',
        aidHex: dataHex,
        detail: `P1=0x${p1.toString(16).toUpperCase().padStart(2, '0')} FID=${dataHex}`,
      };
    }
  }

  const insName = ISO7816_INS_NAMES[ins] || `CLA=${cla.toString(16).toUpperCase().padStart(2, '0')} INS=${ins.toString(16).toUpperCase().padStart(2, '0')}`;
  return {
    insName,
    targetLabel: `${insName} (P1=${p1.toString(16).toUpperCase().padStart(2, '0')} P2=${p2.toString(16).toUpperCase().padStart(2, '0')})`,
    category: ins === 0xA8 ? 'Payment' : 'ISO 7816-4',
    aidHex: '',
    detail: `${apdu.length}B APDU`,
  };
}

/**
 * Parse user-editable responder rules (one per line: `PREFIX_HEX -> REPLY_HEX`, `*` wildcard supported).
 */
export function parseResponderRules(text) {
  const rules = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.split('#')[0].trim();
    if (!line || !line.includes('->')) continue;
    const [lhs, rhs] = line.split('->', 2).map((s) => s.trim());
    const reply = parseHex(rhs);
    if (!reply.length) continue;
    const prefix = lhs === '*' ? '*' : lhs.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
    if (!prefix) continue;
    rules.push({ prefix, reply, replyHex: fmtHex(reply) });
  }
  return rules;
}

/**
 * Summarize reader behavior & security posture from captured honeypot sessions.
 */
export function summarizeReaderPosture(sessions) {
  const probedTargets = new Map(); // targetLabel -> { category, aidHex, count }
  let totalApdus = 0;
  let uidOnlySessions = 0;

  for (const s of (sessions || [])) {
    if (!s.apdus || !s.apdus.length) {
      uidOnlySessions++;
      continue;
    }
    for (const a of s.apdus) {
      totalApdus++;
      const key = a.targetLabel || a.insName;
      const cur = probedTargets.get(key) || { label: key, category: a.category, aidHex: a.aidHex, count: 0 };
      cur.count++;
      probedTargets.set(key, cur);
    }
  }

  const findings = [];
  if (sessions.length > 0 && totalApdus === 0) {
    findings.push('HIGH RISK: Reader connected via ISO 14443-A anti-collision but sent ZERO ISO 7816-4 APDUs (strong indicator of UID-only / unauthenticated access control).');
  } else if (uidOnlySessions > 0 && totalApdus > 0) {
    findings.push(`${uidOnlySessions} of ${sessions.length} session(s) ended without APDUs (possible quick UID-only poll or RF loss).`);
  }
  const cats = new Set(Array.from(probedTargets.values()).map((v) => v.category));
  if (cats.has('DESFire')) findings.push('Reader actively probes MIFARE DESFire native commands.');
  if (cats.has('Access Control')) findings.push('Reader probes enterprise physical access applets (e.g., HID SEOS / Apple HomeKey).');
  if (cats.has('Payment')) findings.push('Reader probes contactless EMV payment applications (PPSE / card brands).');
  if (cats.has('NDEF')) findings.push('Reader probes NFC Forum Type 4 NDEF.');
  if (cats.has('Mobile Wallet')) findings.push('Reader probes mobile wallet loyalty/pass protocols (Apple VAS / Google Smart Tap).');

  return {
    sessionCount: sessions.length,
    totalApdus,
    uidOnlySessions,
    probedTargets: Array.from(probedTargets.values()),
    findings,
  };
}

export function formatHoneypotReport(sessions) {
  const sum = summarizeReaderPosture(sessions);
  const lines = [
    '=== Field532 External Reader Protocol & APDU Responder Report ===',
    `Generated: ${new Date().toISOString()}`,
    `Sessions Captured: ${sum.sessionCount} | Total APDUs: ${sum.totalApdus} | UID-Only Sessions: ${sum.uidOnlySessions}`,
    '',
    '--- Security Posture Findings ---',
    ...(sum.findings.length ? sum.findings.map((f) => `- ${f}`) : ['- No sessions captured yet.']),
    '',
    '--- Probed Applications & Commands ---',
    ...(sum.probedTargets.length
      ? sum.probedTargets.map((t) => `- [${t.category}] ${t.label} (x${t.count})`)
      : ['- None']),
    '',
    '--- Session APDU Timeline ---',
  ];
  for (const s of (sessions || [])) {
    lines.push(`Session #${s.id} (${s.startedAt}, mode=${s.mode}, initRx=${s.initRxHex || '-'})`);
    if (!s.apdus.length) {
      lines.push('  (No APDUs sent after anti-collision)');
    } else {
      for (const a of s.apdus) {
        lines.push(`  +${a.deltaMs}ms  RX <- ${a.rxHex}  [${a.insName}: ${a.targetLabel}]  => TX -> ${a.txHex}`);
      }
    }
  }
  return lines.join('\n') + '\n';
}

export class ReaderHoneypot {
  constructor(driver) {
    this.drv = driver;
    this.running = false;
    this._stopRequested = false;
    this.mode = 'audit_reject'; // 'audit_reject' | 'audit_permissive' | 'scripted'
    this.uid3 = new Uint8Array([0x53, 0x20, 0x01]);
    this.rules = [];
    this.sessions = [];
    this._sessionSeq = 1;
    this._loopPromise = null;
    this.onUpdate = null;
  }

  _selectReply(apdu) {
    const rxCompact = fmtHexCompact(apdu);
    if (this.mode === 'scripted') {
      for (const r of this.rules) {
        if (r.prefix === '*' || rxCompact.startsWith(r.prefix)) {
          return { reply: r.reply, ruleNote: `rule:${r.prefix}` };
        }
      }
      return { reply: new Uint8Array([0x6A, 0x82]), ruleNote: 'default:6A82' };
    }
    if (this.mode === 'audit_permissive') {
      // Accept SELECT with 90 00 (or DESFire SelectApp with 91 00) so the reader reveals its follow-up command!
      if (apdu[0] === 0x90) return { reply: new Uint8Array([0x91, 0x00]), ruleNote: 'permissive:9100' };
      return { reply: new Uint8Array([0x90, 0x00]), ruleNote: 'permissive:9000' };
    }
    // audit_reject: return File/App Not Found so the reader walks through its entire fallback priority list
    if (apdu[0] === 0x90) return { reply: new Uint8Array([0x91, 0xA0]), ruleNote: 'reject:91A0' };
    return { reply: new Uint8Array([0x6A, 0x82]), ruleNote: 'reject:6A82' };
  }

  status() {
    return {
      running: this.running,
      mode: this.mode,
      uid: '08 ' + fmtHex(this.uid3),
      sessions: this.sessions,
      summary: summarizeReaderPosture(this.sessions),
    };
  }

  _emit() {
    if (this.onUpdate) this.onUpdate(this.status());
  }

  clear() {
    this.sessions = [];
    this._sessionSeq = 1;
    this._emit();
  }

  async start({ mode = 'audit_reject', uidHex = '532001', rulesText = '' } = {}) {
    if (this.running) await this.stop();
    this.mode = mode;
    const raw = uidHex ? parseHex(uidHex) : new Uint8Array([0x53, 0x20, 0x01]);
    this.uid3 = raw.length >= 3 ? raw.slice(-3) : concatBytes(new Uint8Array(3 - raw.length), raw);
    this.rules = parseResponderRules(rulesText);
    this._stopRequested = false;
    this.running = true;
    this.drv.log.add(
      `Started External Reader Protocol Analyzer (mode=${mode}, UID=08 ${fmtHex(this.uid3)}, ${this.rules.length} rule(s))`,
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
    this.drv.log.add('Stopped External Reader Protocol Analyzer', { level: 'emu', category: 'emulation' });
    this._emit();
    return this.status();
  }

  async _loop() {
    const mifareParams = concatBytes(new Uint8Array([0x04, 0x00]), this.uid3, new Uint8Array([0x20]));
    while (!this._stopRequested && this.drv.connected) {
      let initRes;
      try {
        initRes = await this.drv.tgInitAsTarget({ mode: 0x05, mifareParams, timeoutMs: 1500 });
      } catch {
        if (!this._stopRequested) await new Promise((r) => setTimeout(r, 15));
        continue;
      }
      if (this._stopRequested) break;

      const t0 = Date.now();
      const session = {
        id: this._sessionSeq++,
        startedAt: new Date().toISOString(),
        mode: this.mode,
        initMode: initRes?.mode ?? 0,
        initRxHex: (initRes?.initiatorCmd || initRes?.initiatorCommand) ? fmtHex(initRes.initiatorCmd || initRes.initiatorCommand) : '',
        apdus: [],
      };
      this.sessions.unshift(session);
      if (this.sessions.length > 50) this.sessions.length = 50;
      this._emit();

      while (!this._stopRequested) {
        let res;
        try { res = await this.drv.tgGetData(1500); } catch { break; }
        if (res.status !== 0 || !res.data.length) break;

        const info = classifyIncomingApdu(res.data);
        const { reply, ruleNote } = this._selectReply(res.data);
        const entry = {
          deltaMs: Date.now() - t0,
          rxHex: fmtHex(res.data),
          txHex: fmtHex(reply),
          ruleNote,
          ...info,
        };
        session.apdus.push(entry);
        this.drv.log.add(
          `Reader Analyzer #${session.id}: Reader sent ${info.insName} (${info.targetLabel}) -> replied ${entry.txHex}`,
          { level: 'emu', category: 'emulation', rx: res.data, tx: reply },
        );
        this._emit();

        try {
          const st2 = await this.drv.tgSetData(reply, 1500);
          if (st2 !== 0) break;
        } catch { break; }
      }
      this._emit();
    }
    this.running = false;
    this._emit();
  }
}
