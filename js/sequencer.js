// Field532 Multi-Step APDU / PN532 Protocol Sequencer & Defensive NDEF/TLV Boundary Vector Generator
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, fmtHexCompact, parseHex, concatBytes, sleep } from './constants.js';
import { decodeStatusWord } from './iso7816.js';
import { encodeRecords, wrapNdefTlv } from './ndef.js';

export const SEQUENCER_PRESETS = [
  {
    id: 'emv_ppse',
    name: 'EMV PPSE Select & Verify SW 9000',
    script: `# Select Contactless EMV PPSE (2PAY.SYS.DDF01)
SELECT
APDU 00A404000E325041592E5359532E444446303100
ASSERT SW==9000
ASSERT RX LEN>=10`,
  },
  {
    id: 'desfire_audit',
    name: 'DESFire GetVersion + KeySettings Posture Check',
    script: `# DESFire EV1/EV2/EV3 read-only posture sequence
SELECT
APDU 9060000000
ASSERT SW==91AF
APDU 90AF000000
ASSERT SW==91AF
APDU 90AF000000
ASSERT SW==9100
APDU 905A00000300000000
ASSERT SW==9100
APDU 9045000000
ASSERT SW==9100`,
  },
  {
    id: 'fido2_info',
    name: 'FIDO2 / CTAP2 Select + authenticatorGetInfo',
    script: `# Select FIDO2 applet and query CTAP2 GetInfo (0x04)
SELECT
APDU 00A4040008A0000006472F000100
ASSERT SW==9000
APDU 80100000010400
ASSERT SW==9000`,
  },
  {
    id: 'piv_chuid',
    name: 'NIST PIV Select + Public CHUID Read',
    script: `# Select NIST SP 800-73 PIV & read public CHUID (5FC102)
SELECT
APDU 00A4040005A00000030800
ASSERT SW==9000
APDU 00CB3FFF055C035FC10200
ASSERT SW==9000`,
  },
  {
    id: 'pn532_health',
    name: 'PN532 Firmware & General Status Sanity Sequence',
    script: `# Pure PN532 hardware check (no card needed)
PN532 02
ASSERT RX LEN>=4
PN532 04
ASSERT RX LEN>=3`,
  },
];

/**
 * Parse a multi-step protocol sequencer script into executable steps.
 */
export function parseSequencerScript(text) {
  const steps = [];
  const lines = String(text || '').split(/\r?\n/);
  lines.forEach((raw, idx) => {
    const line = raw.split('#')[0].trim();
    if (!line) return;
    const parts = line.split(/\s+/);
    const op = parts[0].toUpperCase();
    const arg = line.slice(parts[0].length).trim();
    steps.push({ lineNum: idx + 1, raw: line, op, arg });
  });
  return steps;
}

/**
 * Execute a deterministic multi-step APDU / PN532 protocol sequence with live assertions.
 */
export async function runProtocolSequence(drv, scriptText, { onStep = null, shouldStop = null } = {}) {
  const steps = parseSequencerScript(scriptText);
  if (!steps.length) throw new Error('Sequencer script has no executable steps');

  const vars = { UID: '', LAST_RX: '', SW: '' };
  let tg = 1;
  const results = [];
  let passed = 0;
  let failed = 0;
  const tStart = Date.now();

  const subst = (str) => str
    .replace(/\$UID\b/g, vars.UID)
    .replace(/\$LAST_RX\b/g, vars.LAST_RX)
    .replace(/\$SW\b/g, vars.SW);

  for (let i = 0; i < steps.length; i++) {
    if (shouldStop && shouldStop()) break;
    const s = steps[i];
    const arg = subst(s.arg);
    const t0 = Date.now();
    const rec = { step: i + 1, lineNum: s.lineNum, op: s.op, arg, ok: true, detail: '', txHex: '', rxHex: '', sw: '', ms: 0 };

    try {
      if (s.op === 'SELECT') {
        let targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1000).catch(() => []);
        if (!targets.length) targets = await drv.inListPassiveTarget(1, 0x03, new Uint8Array([0x00]), 600).catch(() => []);
        if (!targets.length) targets = await drv.inListPassiveTarget(1, 0x01, new Uint8Array([0x00, 0xFF, 0xFF, 0x01, 0x00]), 600).catch(() => []);
        if (!targets.length) targets = await drv.inListPassiveTarget(1, 0x04, new Uint8Array(0), 600).catch(() => []);
        if (!targets.length) throw new Error('No NFC card detected (14443-A/B, FeliCa, or Topaz)');
        tg = targets[0].tg;
        vars.UID = fmtHexCompact(targets[0].uid);
        rec.detail = `Selected Tg #${tg} (${targets[0].protocol || 'ISO14443-A'}, UID=${fmtHex(targets[0].uid)}, SAK=0x${(targets[0].sak ?? 0).toString(16).toUpperCase().padStart(2, '0')})`;
      } else if (s.op === 'APDU') {
        const apdu = parseHex(arg);
        if (!apdu.length) throw new Error('Empty APDU hex');
        rec.txHex = fmtHex(apdu);
        const r = await drv.inDataExchange(tg, apdu, 2000);
        if (r.status !== 0) throw new Error(`InDataExchange status 0x${r.status.toString(16).toUpperCase()}`);
        rec.rxHex = fmtHex(r.data);
        vars.LAST_RX = fmtHexCompact(r.data);
        if (r.data.length >= 2) {
          const sw1 = r.data[r.data.length - 2];
          const sw2 = r.data[r.data.length - 1];
          const swObj = decodeStatusWord(sw1, sw2);
          rec.sw = swObj.hex;
          vars.SW = swObj.hex;
          rec.detail = `SW=${swObj.hex} (${swObj.text}), ${r.data.length - 2}B body`;
        } else {
          vars.SW = '';
          rec.detail = `RX ${r.data.length}B`;
        }
      } else if (s.op === 'PN532') {
        const bytes = parseHex(arg);
        if (!bytes.length) throw new Error('Empty PN532 command hex');
        rec.txHex = fmtHex(bytes);
        const rx = await drv.sendCommand(bytes[0], bytes.slice(1), { timeoutMs: 1500 });
        rec.rxHex = fmtHex(rx);
        vars.LAST_RX = fmtHexCompact(rx);
        rec.detail = `PN532 OK (${rx.length}B response)`;
      } else if (s.op === 'SLEEP') {
        const ms = Math.max(1, Math.min(10000, Number(arg) || 100));
        await sleep(ms);
        rec.detail = `Slept ${ms} ms`;
      } else if (s.op === 'ASSERT') {
        const expr = arg.trim();
        const mSw = expr.match(/^SW\s*==\s*([0-9A-Fa-f]{4})$/i);
        const mSwNe = expr.match(/^SW\s*!=\s*([0-9A-Fa-f]{4})$/i);
        const mLen = expr.match(/^RX\s+LEN\s*>=\s*(\d+)$/i);
        const mCont = expr.match(/^RX\s+CONTAINS\s+([0-9A-Fa-f\s]+)$/i);
        if (mSw) {
          const exp = mSw[1].toUpperCase();
          rec.ok = vars.SW.toUpperCase() === exp;
          rec.detail = `SW==${exp} (got ${vars.SW || 'none'})`;
        } else if (mSwNe) {
          const exp = mSwNe[1].toUpperCase();
          rec.ok = vars.SW.toUpperCase() !== exp;
          rec.detail = `SW!=${exp} (got ${vars.SW || 'none'})`;
        } else if (mLen) {
          const minBytes = Number(mLen[1]);
          const gotBytes = vars.LAST_RX.length / 2;
          rec.ok = gotBytes >= minBytes;
          rec.detail = `RX LEN>=${minBytes} (got ${gotBytes}B)`;
        } else if (mCont) {
          const needle = mCont[1].replace(/\s+/g, '').toUpperCase();
          rec.ok = vars.LAST_RX.toUpperCase().includes(needle);
          rec.detail = `RX CONTAINS ${needle} (${rec.ok ? 'matched' : 'not found'})`;
        } else {
          throw new Error(`Unsupported ASSERT expression: "${expr}"`);
        }
      } else {
        throw new Error(`Unknown sequencer opcode: "${s.op}"`);
      }
    } catch (e) {
      rec.ok = false;
      rec.detail = e.message;
    }

    rec.ms = Date.now() - t0;
    if (rec.ok) passed++;
    else failed++;
    results.push(rec);
    if (typeof onStep === 'function') onStep(rec, results);
  }

  const out = {
    total: results.length,
    passed,
    failed,
    allPassed: failed === 0 && results.length > 0,
    elapsedMs: Date.now() - tStart,
    vars,
    results,
  };
  drv.log.add(
    `Protocol Sequencer finished: ${passed}/${results.length} passed (${out.elapsedMs}ms)`,
    { level: out.allPassed ? 'tag' : 'warn', category: 'pn532' },
  );
  return out;
}

// ============================================================================
// Defensive NDEF / TLV Spec-Boundary Test Vector Generator (For Lab Parser QA)
// ============================================================================

export const NDEF_BOUNDARY_VECTORS = [
  {
    id: 'empty_record',
    name: 'Empty NDEF Record (TNF=0x00, 0B payload)',
    desc: 'Spec-minimum 3-byte NDEF message (D0 00 00) testing empty-record handling in mobile/embedded parsers.',
  },
  {
    id: 'tlv_3byte_256',
    name: '3-Byte TLV Length Boundary (256B NDEF)',
    desc: 'Exact 256-byte NDEF message forcing 3-byte TLV encoding (03 FF 01 00) where naive 1-byte TLV parsers fail.',
  },
  {
    id: 'chunked_3part',
    name: 'Chunked 3-Part NDEF Record (CF=1 -> TNF=6 -> CF=0)',
    desc: 'Splits a single text record across 3 NDEF chunks per NFC Forum RTD spec to test chunk reassembly.',
  },
  {
    id: 'nested_sp_deep',
    name: 'Smart Poster with Multi-Title + Action + Size',
    desc: 'Nested Smart Poster containing multiple language titles, URI, action byte, and size sub-records.',
  },
  {
    id: 'null_utf8_edge',
    name: 'Embedded Null Byte & Multi-Byte UTF-8 Text Record',
    desc: 'Tests C-string null truncation and multi-byte UTF-8 boundary handling in native NDEF decoders.',
  },
  {
    id: 'truncated_payload',
    name: 'Malformed: Declared Length > Actual Bytes (Parser Safety)',
    desc: 'Declares a 64-byte payload with only 4 bytes present; verifies target parser rejects cleanly without OOB read.',
  },
  {
    id: 'unknown_tnf_7',
    name: 'Malformed: Reserved TNF=0x07 Header',
    desc: 'Uses NFC Forum reserved TNF value 0x07 to test strict header validation in custom readers.',
  },
];

export function buildNdefBoundaryVector(vectorId) {
  let ndef;
  let note = '';
  if (vectorId === 'empty_record') {
    ndef = new Uint8Array([0xD0, 0x00, 0x00]);
    note = 'MB=1 ME=1 SR=1 TNF=0x00 Empty';
  } else if (vectorId === 'tlv_3byte_256') {
    // Text record header: D1 01 <payloadLen> 54 02 'e' 'n' <text> -> total 256B when payloadLen=252 (text=249B)
    const text = 'A'.repeat(249);
    ndef = encodeRecords([{ kind: 'text', lang: 'en', text }]);
    note = `${ndef.length}B NDEF -> triggers 3-byte TLV (03 FF ...)`;
  } else if (vectorId === 'chunked_3part') {
    const enc = new TextEncoder();
    // Chunk 1: MB=1 ME=0 CF=1 SR=1 TNF=0x01 Type='T' Payload=[0x02,'e','n','Part1-']
    const c1 = concatBytes(new Uint8Array([0xB1, 0x01, 9, 0x54, 0x02, 0x65, 0x6E]), enc.encode('Part1-'));
    // Chunk 2: MB=0 ME=0 CF=1 SR=1 TNF=0x06 TypeLen=0 Payload='Part2-'
    const c2 = concatBytes(new Uint8Array([0x36, 0x00, 6]), enc.encode('Part2-'));
    // Chunk 3: MB=0 ME=1 CF=0 SR=1 TNF=0x06 TypeLen=0 Payload='Part3'
    const c3 = concatBytes(new Uint8Array([0x56, 0x00, 5]), enc.encode('Part3'));
    ndef = concatBytes(c1, c2, c3);
    note = '3-chunk reassembly test ("Part1-Part2-Part3")';
  } else if (vectorId === 'nested_sp_deep') {
    ndef = encodeRecords([{
      kind: 'smart_poster',
      uri: 'https://example.invalid/boundary-test',
      title: 'Lab Test Poster',
      lang: 'en',
      action: 0,
      size: 4096,
      mime_type: 'text/plain',
    }]);
    note = 'Nested Smart Poster with URI + Title + Action + Size + Type';
  } else if (vectorId === 'null_utf8_edge') {
    ndef = encodeRecords([{ kind: 'text', lang: 'en', text: 'BEFORE\u0000AFTER-Ω-テスト' }]);
    note = 'Embedded NUL (0x00) + multi-byte UTF-8';
  } else if (vectorId === 'truncated_payload') {
    // MB=1 ME=1 SR=1 TNF=0x01 TypeLen=1 PayloadLen=64 ('T') followed by only 4 bytes!
    ndef = new Uint8Array([0xD1, 0x01, 0x40, 0x54, 0x02, 0x65, 0x6E, 0x41]);
    note = 'Declared 64B payload, only 4B present (tests bounds checks)';
  } else if (vectorId === 'unknown_tnf_7') {
    ndef = new Uint8Array([0xD7, 0x01, 0x04, 0x58, 0xDE, 0xAD, 0xBE, 0xEF]);
    note = 'Reserved TNF=0x07 header (tests strict TNF validation)';
  } else {
    throw new Error(`Unknown boundary vector: ${vectorId}`);
  }

  const tlv = wrapNdefTlv(ndef);
  return {
    id: vectorId,
    ndefBytes: ndef,
    ndefHex: fmtHex(ndef),
    tlvBytes: tlv,
    tlvHex: fmtHex(tlv),
    ndefLen: ndef.length,
    tlvLen: tlv.length,
    note,
  };
}
