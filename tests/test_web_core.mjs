// Comprehensive Automated Test Suite for Field532 (JS Core) | Adam Risi <ajrisi@gmail.com>
// Run with: node --test tests/test_web_core.mjs

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { parseHex, fmtHex, equalBytes } from '../js/constants.js';
import { PN532Driver, PN532Error, buildPn532Frame, parsePn532Frame } from '../js/pn532.js';
import { MockPN532Transport, MockNTAG215 } from '../js/transports.js';
import { encodeRecords, decodeRecords, wrapNdefTlv, unwrapNdefTlv, encodeRawNdefMessage, TNF_WELL_KNOWN } from '../js/ndef.js';
import { TagManager, exportFlipperNfc, importFlipperNfc, diffTags, encodeValueBlock, decodeValueBlock } from '../js/tags.js';
import { CardEmulator } from '../js/emulator.js';
import { describeType2Byte, describeMifareClassicByte } from '../js/memdocs.js';
import { renderMarkdown } from '../js/markdown.js';
import { RECORD_DOCS, COMMON_FIELD_DOCS } from '../js/ndefdocs.js';
import { des3CbcEncrypt, des3CbcDecrypt, ULTRALIGHT_C_DEFAULT_KEY } from '../js/des3.js';
import { inspectDesfire, parseSunParameters } from '../js/desfire.js';
import { decodeStatusWord, parseBerTlv, inspectEmvPpse } from '../js/iso7816.js';
import { CMD_IN_LIST_PASSIVE_TARGET, CMD_IN_DATA_EXCHANGE, concatBytes } from '../js/constants.js';

describe('PN532 HSU Framing', () => {
  it('builds and parses normal frames', () => {
    const frame = buildPn532Frame(new Uint8Array([0x02]));
    assert.deepEqual(frame, new Uint8Array([0x00, 0x00, 0xFF, 0x02, 0xFE, 0xD4, 0x02, 0x2A, 0x00]));
    const parsed = parsePn532Frame(frame);
    assert.equal(parsed.tfi, 0xD4);
    assert.deepEqual(parsed.payload, new Uint8Array([0x02]));
  });

  it('builds and parses extended frames (>255 bytes)', () => {
    const big = new Uint8Array(257);
    big[0] = 0x40;
    for (let i = 1; i < 257; i++) big[i] = i & 0xFF;
    const frame = buildPn532Frame(big);
    assert.equal(frame[3], 0xFF);
    assert.equal(frame[4], 0xFF);
    const parsed = parsePn532Frame(frame);
    assert.deepEqual(parsed.payload, big);
  });

  it('rejects bad LCS and DCS checksums', () => {
    const frame = buildPn532Frame(new Uint8Array([0x02]));
    const badLcs = new Uint8Array(frame); badLcs[4] ^= 0x01;
    assert.throws(() => parsePn532Frame(badLcs), PN532Error);
    const badDcs = new Uint8Array(frame); badDcs[badDcs.length - 2] ^= 0x01;
    assert.throws(() => parsePn532Frame(badDcs), PN532Error);
  });
});

describe('NDEF Codec (All 15 NDEF Record Types)', () => {
  it('round-trips every record type cleanly', () => {
    const records = [
      { kind: 'text', lang: 'en', encoding: 'utf-8', text: 'Hello Web Serial!', id: 'r1' },
      { kind: 'text', lang: 'ja', encoding: 'utf-16', text: 'こんにちは' },
      { kind: 'uri', prefix: 'https://', uri: 'example.com/nfc?x=1' },
      { kind: 'smart_poster', uri: 'https://example.com/field532', title: 'Field532', lang: 'en', action: '0', mime_type: 'text/html' },
      { kind: 'wifi', ssid: 'HomeNet', password: 'SecretPassword!', auth: 'wpa2_personal', encryption: 'aes', mac: 'AA:BB:CC:DD:EE:FF' },
      { kind: 'vcard', name: 'Ada Lovelace', org: 'Engine Co', title: 'CTO', phone: '+15551234567', email: 'ada@example.com', url: 'https://example.com', address: '123 Main', note: 'Hi' },
      { kind: 'calendar', title: 'NFC Demo', start: '20261207T120000Z', end: '20261207T130000Z', location: 'Lab', description: 'Bring tags' },
      { kind: 'email', to: 'hi@example.com', subject: 'Hello', body: 'World' },
      { kind: 'tel', number: '+15559876543' },
      { kind: 'sms', number: '+15551112222', body: 'Ping!' },
      { kind: 'geo', lat: '37.7749', lon: '-122.4194', query: 'SF' },
      { kind: 'bluetooth', mac: '11:22:33:44:55:66', name: 'Speaker', cod: '240404' },
      { kind: 'aar', package: 'com.spotify.music' },
      { kind: 'mime', mime_type: 'application/json', payload: '{"a":1}', as_hex: false },
      { kind: 'external', ext_type: 'example.com:sensor', payload: '22C', as_hex: false },
      { kind: 'raw', tnf: 5, type_str: '', payload_hex: 'DE AD BE EF' },
    ];
    const encoded = encodeRecords(records);
    const decoded = decodeRecords(encoded);
    assert.equal(decoded.length, records.length);
    assert.equal(decoded[0].text, 'Hello Web Serial!');
    assert.equal(decoded[0].id, 'r1');
    assert.equal(decoded[1].text, 'こんにちは');
    assert.equal(decoded[2].full_uri, 'https://example.com/nfc?x=1');
    assert.equal(decoded[3].title, 'Field532');
    assert.equal(decoded[4].ssid, 'HomeNet');
    assert.equal(decoded[4].password, 'SecretPassword!');
    assert.equal(decoded[5].name, 'Ada Lovelace');
    assert.ok(decoded[5].raw_text.includes('BEGIN:VCARD'));
    assert.equal(decoded[6].title, 'NFC Demo');
    assert.ok(decoded[6].raw_text.includes('BEGIN:VCALENDAR'));
    assert.equal(decoded[7].to, 'hi@example.com');
    assert.equal(decoded[8].number, '+15559876543');
    assert.equal(decoded[9].body, 'Ping!');
    assert.equal(decoded[10].lat, '37.7749');
    assert.equal(decoded[11].mac, '11:22:33:44:55:66');
    assert.equal(decoded[12].package, 'com.spotify.music');
    assert.equal(decoded[13].payload, '{"a":1}');
    assert.equal(decoded[14].payload, '22C');
    assert.equal(decoded[15].payload_hex, 'DE AD BE EF');
  });

  it('handles >255B NDEF with 3-byte TLV length', () => {
    const big = 'X'.repeat(310);
    const ndef = encodeRecords([{ kind: 'text', lang: 'en', text: big }]);
    const tlv = wrapNdefTlv(ndef);
    assert.equal(tlv[0], 0x03);
    assert.equal(tlv[1], 0xFF);
    const unwrapped = unwrapNdefTlv(tlv);
    assert.equal(decodeRecords(unwrapped)[0].text, big);
  });

  it('supports Smart Poster icon, size, multi-titles, chunked NDEF, Absolute URI, Handover, and Signature', () => {
    // Smart Poster with icon + size + localized titles
    const spEnc = encodeRecords([{
      kind: 'smart_poster',
      uri: 'https://example.com/poster',
      titles: [{ lang: 'en', text: 'Hello' }, { lang: 'fr', text: 'Bonjour' }],
      action: '0',
      size: 4096,
      mime_type: 'text/html',
      icon_mime: 'image/png',
      icon_hex: '89 50 4E 47 0D 0A 1A 0A',
    }, {
      kind: 'absolute_uri',
      uri: 'https://example.org/abs',
    }]);
    const dec = decodeRecords(spEnc);
    assert.equal(dec[0].titles.length, 2);
    assert.equal(dec[0].titles[1].text, 'Bonjour');
    assert.equal(dec[0].size, '4096');
    assert.equal(dec[0].icon_mime, 'image/png');
    assert.equal(dec[0].icon_hex, '89 50 4E 47 0D 0A 1A 0A');
    assert.equal(dec[1].kind, 'absolute_uri');
    assert.equal(dec[1].full_uri, 'https://example.org/abs');

    // Chunked NDEF record (MB|CF|SR|TNF=1 'T' + ME|SR|TNF=6 unchanged)
    const chunk1 = new Uint8Array([0xB1, 0x01, 0x05, 0x54, 0x02, 0x65, 0x6E, 0x48, 0x69]); // "Hi"
    const chunk2 = new Uint8Array([0x56, 0x00, 0x01, 0x21]); // "!"
    const chunkedRecs = decodeRecords(new Uint8Array([...chunk1, ...chunk2]));
    assert.equal(chunkedRecs.length, 1);
    assert.equal(chunkedRecs[0].text, 'Hi!');

    // Handover Select (Hs) & Signature (Sig)
    const ac = encodeRawNdefMessage([{ tnf: TNF_WELL_KNOWN, typeBytes: new TextEncoder().encode('ac'), payload: new Uint8Array([0x01, 0x02, 0x30, 0x31]) }]);
    const hsAndSig = encodeRawNdefMessage([
      { tnf: TNF_WELL_KNOWN, typeBytes: new TextEncoder().encode('Hs'), payload: new Uint8Array([0x12, ...ac]) },
      { tnf: TNF_WELL_KNOWN, typeBytes: new TextEncoder().encode('Sig'), payload: new Uint8Array([0x01, 0x0A, 0x00, 0x00]) },
    ]);
    const special = decodeRecords(hsAndSig);
    assert.equal(special[0].kind, 'handover');
    assert.equal(special[0].version, '1.2');
    assert.equal(special[1].kind, 'signature');
    assert.equal(special[1].sig_type, 'ECDSA-P256');
  });
});

describe('Tag Operations, Cloning, Password, Lock Safety & Flipper .nfc', () => {
  async function setup() {
    const transport = new MockPN532Transport(new MockNTAG215(parseHex('04112233445566')));
    const drv = new PN532Driver();
    await drv.connect(transport);
    const mgr = new TagManager(drv);
    return { transport, drv, mgr };
  }

  it('writes, reads, reorders, diffs, and exports/imports Flipper .nfc', async () => {
    const { mgr } = await setup();
    const recs = [
      { kind: 'uri', prefix: 'https://', uri: 'github.com' },
      { kind: 'text', lang: 'en', text: 'Second' },
    ];
    const wr = await mgr.writeNdef(recs, { verify: true });
    assert.equal(wr.verified, true);
    const tag1 = await mgr.readTag();
    assert.equal(tag1.chip, 'NTAG215');
    assert.equal(tag1.records[0].full_uri, 'https://github.com');
    assert.equal(tag1.records[1].text, 'Second');

    // Flipper .nfc export & import round-trip
    const flipperText = exportFlipperNfc(tag1);
    assert.ok(flipperText.includes('Filetype: Flipper NFC device'));
    const imported = importFlipperNfc(flipperText);
    assert.equal(imported.records.length, 2);
    assert.equal(imported.records[0].full_uri, 'https://github.com');

    // Reorder & diff
    await mgr.writeNdef([recs[1], recs[0]], { verify: true });
    const tag2 = await mgr.readTag();
    assert.equal(tag2.records[0].text, 'Second');
    const diff = diffTags(tag1, tag2);
    assert.equal(diff.sameNdef, false);
    assert.ok(diff.pageDiffs.length > 0);
  });

  it('clones NDEF and full user memory onto blank tags', async () => {
    const { transport, mgr } = await setup();
    await mgr.writeNdef([{ kind: 'text', lang: 'en', text: 'Clone me!' }]);
    const src = await mgr.readTag();

    transport.tag = new MockNTAG215(parseHex('04AABBCCDDEEFF'));
    const r1 = await mgr.cloneTag(src, { mode: 'ndef' });
    assert.equal(r1.verified, true);
    const t2 = await mgr.readTag();
    assert.equal(t2.records[0].text, 'Clone me!');

    transport.tag = new MockNTAG215(parseHex('04998877665544'));
    const r2 = await mgr.cloneTag(src, { mode: 'full' });
    assert.equal(r2.pages_written, 126);
    const t3 = await mgr.readTag();
    assert.equal(t3.ndef_hex, src.ndef_hex);
  });

  it('enforces password protection lifecycle and lock safety guards', async () => {
    const { mgr } = await setup();
    await mgr.setPassword('12345678', 'CAFE', { auth0: 4, protectRead: false });
    assert.equal((await mgr.readTag()).password_protected, true);

    await assert.rejects(() => mgr.writeNdef([{ kind: 'text', lang: 'en', text: 'Blocked' }]), PN532Error);
    const ok = await mgr.writeNdef([{ kind: 'text', lang: 'en', text: 'Allowed' }], { passwordHex: '12345678' });
    assert.equal(ok.verified, true);

    await mgr.removePassword('12345678');
    assert.equal((await mgr.readTag()).password_protected, false);

    // NTAG21x Mirroring & Tap Counter config
    await mgr.configureNtagMirrorAndCounter({ mirrorConf: 3, mirrorByte: 1, mirrorPage: 8, counterEn: true, counterPwdProt: false, strongMod: true });
    const afterMirror = await mgr.readTag();
    const cfg0b0 = describeType2Byte(afterMirror, 131, 0);
    assert.ok(cfg0b0.bits.some((b) => b.name === 'MIRROR_CONF' && b.val === '11'));
    const cfg1b0 = describeType2Byte(afterMirror, 132, 0);
    assert.ok(cfg1b0.bits.some((b) => b.name === 'NFC_CNT_EN' && b.val === '1'));

    // Lock safety guards
    await assert.rejects(() => mgr.lockTag({ confirmIrreversible: false, confirmPhrase: 'LOCK' }), PN532Error);
    await assert.rejects(() => mgr.lockTag({ confirmIrreversible: true, confirmPhrase: 'NOPE' }), PN532Error);
    assert.equal((await mgr.readTag()).locked, false);

    // Explicit lock on mock tag
    await mgr.lockTag({ confirmIrreversible: true, confirmPhrase: 'LOCK' });
    assert.equal((await mgr.readTag()).locked, true);
    await assert.rejects(() => mgr.writeNdef([{ kind: 'text', lang: 'en', text: 'Nope' }]), PN532Error);
  });

  it('reads a tag then emulates it as a Type 4 Tag (full APDU session)', async () => {
    const { drv, mgr } = await setup();
    await mgr.writeNdef([
      { kind: 'uri', prefix: 'https://', uri: 'example.org/emulated' },
      { kind: 'text', lang: 'en', text: 'Emulated!' },
    ]);
    const tag = await mgr.readTag();
    const ndefBytes = parseHex(tag.ndef_hex);

    const emu = new CardEmulator(drv);
    emu.ndefBytes = ndefBytes;
    const state = { selected: null };
    assert.ok(equalBytes(emu.handleApdu(parseHex('00A4040007D276000085010100'), state), parseHex('9000')));
    assert.ok(equalBytes(emu.handleApdu(parseHex('00A4000C02E103'), state), parseHex('9000')));
    const cc = emu.handleApdu(parseHex('00B000000F'), state);
    assert.equal(cc[9], 0xE1);
    assert.equal(cc[10], 0x04);
    assert.ok(equalBytes(emu.handleApdu(parseHex('00A4000C02E104'), state), parseHex('9000')));
    const nl = emu.handleApdu(parseHex('00B0000002'), state);
    const nlen = (nl[0] << 8) | nl[1];
    assert.equal(nlen, ndefBytes.length);
    const payloadResp = emu.handleApdu(new Uint8Array([0x00, 0xB0, 0x00, 0x02, nlen]), state);
    const recs = decodeRecords(payloadResp.slice(0, -2));
    assert.equal(recs[0].full_uri, 'https://example.org/emulated');
    assert.equal(recs[1].text, 'Emulated!');
    // Read-only rejects UPDATE BINARY
    assert.ok(equalBytes(emu.handleApdu(parseHex('00D60000020000'), state), parseHex('6982')));
  });

  it('supports hardware commands (Diagnose, Register, GPIO, RF, AutoPoll)', async () => {
    const { drv } = await setup();
    assert.deepEqual(await drv.diagnose(0x00, new Uint8Array([0xAA, 0xBB])), new Uint8Array([0x00, 0xAA, 0xBB]));
    await drv.writeRegister([[0x6302, 0x42]]);
    assert.equal((await drv.readRegister([0x6302]))[0x6302], 0x42);
    await drv.writeGPIO(0x05, null);
    assert.equal((await drv.readGPIO()).p3, 0x05);
    await drv.setRfField(false);
    assert.equal(drv.rfFieldOn, false);
    const poll = await drv.inAutoPoll();
    assert.equal(poll.length, 1);
    assert.ok(drv.log.entries.some((e) => e.txHex && e.rxHex));
  });
});

describe('Self-Documenting Memory Byte & Bit Inspector', () => {
  it('documents NTAG215 UID/BCC, Static Lock, CC, Dynamic Lock, CFG0/CFG1, PWD/PACK bit-by-bit', async () => {
    const transport = new MockPN532Transport(new MockNTAG215(parseHex('04112233445566')));
    const drv = new PN532Driver();
    await drv.connect(transport);
    const mgr = new TagManager(drv);
    const tag = await mgr.readTag();

    // Page 0 Byte 0 (NXP) & Byte 3 (BCC0 valid)
    const p0b0 = describeType2Byte(tag, 0, 0);
    assert.ok(p0b0.byteDesc.includes('NXP'));
    const p0b3 = describeType2Byte(tag, 0, 3);
    assert.ok(p0b3.byteDesc.includes('VALID'));

    // Page 2 Byte 2 (Static Lock0: 8 bit rows)
    const lock0 = describeType2Byte(tag, 2, 2);
    assert.equal(lock0.bits.length, 8);
    assert.equal(lock0.bits[4].name, 'L_CC');

    // Page 3 Byte 2 (CC2 = 0x3E = 496 bytes) & Byte 3 (CC3 read/write nibbles)
    const cc2 = describeType2Byte(tag, 3, 2);
    assert.ok(cc2.byteDesc.includes('496'));
    const cc3 = describeType2Byte(tag, 3, 3);
    assert.equal(cc3.bits.length, 2);

    // Page 131 Byte 3 (AUTH0 = 0xFF -> disabled) & Page 132 Byte 0 (ACCESS bitfields)
    const auth0 = describeType2Byte(tag, 131, 3);
    assert.ok(auth0.byteDesc.includes('DISABLED'));
    const access = describeType2Byte(tag, 132, 0);
    assert.ok(access.bits.some((b) => b.name === 'PROT'));
    assert.ok(access.bits.some((b) => b.name === 'CFGLCK'));
    assert.ok(access.bits.some((b) => b.name === 'AUTHLIM'));
  });

  it('decodes MIFARE Classic Block 0 and Sector Trailer C1/C2/C3 access bits', () => {
    const fakeMifare = {
      chip: 'MIFARE Classic 1K',
      sectors: [{
        sector: 0,
        authed: true,
        blocks: [
          { block: 0, hex: '04 11 22 33 04 08 04 00 00 00 00 00 00 00 00 00', is_trailer: false },
          { block: 3, hex: '00 00 00 00 00 00 FF 07 80 69 FF FF FF FF FF FF', is_trailer: true },
        ],
      }],
    };
    const sak = describeMifareClassicByte(fakeMifare, 0, 0, 5);
    assert.ok(sak.byteDesc.includes('MIFARE Classic 1K'));

    const trailer = describeMifareClassicByte(fakeMifare, 0, 3, 6);
    assert.ok(trailer.byteDesc.includes('VALID'));
    assert.equal(trailer.bits.length, 4);
    assert.equal(trailer.bits[0].val, '000');
    assert.equal(trailer.bits[3].val, '001');
  });

  it('renders Markdown README cleanly for the in-app README tab', () => {
    const html = renderMarkdown('# Field532\n\nCreated by **Adam Risi** with `PN532`.\n\n| A | B |\n|---|---|\n| 1 | 2 |\n\n```bash\necho hi\n```');
    assert.ok(html.includes('<h1 id="field532"'));
    assert.ok(html.includes('<strong>Adam Risi</strong>'));
    assert.ok(html.includes('<code>PN532</code>'));
    assert.ok(html.includes('<table class="md-table">'));
    assert.ok(html.includes('<pre class="md-pre">'));
  });

  it('provides complete modal descriptions and field tooltips for all 16 NDEF record types', () => {
    const expected = [
      'text', 'uri', 'smart_poster', 'wifi', 'vcard', 'calendar', 'email', 'tel',
      'sms', 'geo', 'bluetooth', 'aar', 'mime', 'external', 'absolute_uri', 'raw',
    ];
    for (const kind of expected) {
      assert.ok(RECORD_DOCS[kind], `Missing RECORD_DOCS for ${kind}`);
      assert.ok(RECORD_DOCS[kind].summary.length > 20, `Short summary for ${kind}`);
      assert.ok(Object.keys(RECORD_DOCS[kind].fields).length >= 1, `Missing field docs for ${kind}`);
    }
    assert.ok(COMMON_FIELD_DOCS.id.length > 20);
  });
});

// =============================================================================
// v1.1.0 COMPREHENSIVE SUITES: DESFire, EMV/APDU, Value Blocks, Ultralight C 3DES, Type 1 & Type 3 Write
// =============================================================================

describe('v1.1.0 Suite 1: MIFARE DESFire EV2 & NTAG 424 DNA Inspector', () => {
  it('chains 3-frame GetVersion (91AF), reads FreeMemory, AIDs, FileSettings, and SUN params', async () => {
    const t = new MockPN532Transport(null);
    let verStep = 0;
    let selectedAid = '';
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      // Intercept InListPassiveTarget & InDataExchange for virtual DESFire EV2
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        const uid = parseHex('04112233445566');
        t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 0x03, 0x44, 0x20, uid.length]), uid));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const apdu = p.payload.slice(2);
        const ins = apdu[1];
        if (ins === 0x60) {
          verStep = 1;
          // HW: NXP(04), DESFire(01), sub(01), EV2(12.00), 4KB(18), proto(05)
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), parseHex('0401011200180591AF')));
        } else if (ins === 0xAF && verStep === 1) {
          verStep = 2;
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), parseHex('0401010200180591AF')));
        } else if (ins === 0xAF && verStep === 2) {
          verStep = 0;
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), parseHex('04112233445566AABBCCDDEE24269100')));
        } else if (ins === 0x6E) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), parseHex('000C009100'))); // 3072B free
        } else if (ins === 0x5A) {
          selectedAid = fmtHex(apdu.slice(5, 8)).replace(/\s+/g, '');
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), parseHex('9100')));
        } else if (ins === 0x6A) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), parseHex('0102039100')));
        } else if (ins === 0x6F && selectedAid === '010203') {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), parseHex('01029100')));
        } else if (ins === 0xF5) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), parseHex('0000EEEE0001009100'))); // Standard, Plain, 256B
        } else {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), parseHex('6A82')));
        }
        return;
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);
    const tag = await mgr.readTag();
    assert.ok(tag.desfire);
    assert.ok(tag.desfire.chip.includes('DESFire EV2'));
    assert.equal(tag.desfire.freeMemory, 3072);
    assert.equal(tag.desfire.applications.length, 1);
    assert.equal(tag.desfire.applications[0].aid, '010203');
    assert.equal(tag.desfire.applications[0].files[0].size, 256);

    const sun = parseSunParameters([{ full_uri: 'https://example.com/tap?picc_data=AABBCC&cmac=11223344' }]);
    assert.equal(sun.length, 1);
    assert.equal(sun[0].params.cmac, '11223344');
  });
});

describe('v1.1.0 Suite 2: ISO 7816-4 APDU Console, BER-TLV & Contactless EMV PPSE', () => {
  it('decodes SW1/SW2, parses BER-TLV, and extracts EMV PPSE applications', async () => {
    assert.equal(decodeStatusWord(0x90, 0x00).ok, true);
    assert.ok(decodeStatusWord(0x6A, 0x82).text.includes('not found'));
    assert.ok(decodeStatusWord(0x63, 0xC2).text.includes('2 retries'));

    // Build real BER-TLV PPSE FCI with Visa Credit/Debit AID A0000000031010 + Label "VISA"
    const ppseBody = parseHex('6F26840E325041592E5359532E4444463031A514BF0C11610F4F07A0000000031010500456495341');
    const nodes = parseBerTlv(ppseBody);
    assert.equal(nodes[0].tag, '6F');

    const t = new MockPN532Transport(null);
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 0x00, 0x04, 0x20, 0x04]), parseHex('11223344')));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const apdu = p.payload.slice(2);
        if (apdu[1] === 0xA4 && apdu[4] === 0x0E) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), ppseBody, parseHex('9000')));
        } else {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), parseHex('6A82')));
        }
        return;
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);
    const tag = await mgr.readTag();
    assert.ok(tag.emv);
    assert.equal(tag.emv.apps[0].aid, 'A0000000031010');
    assert.equal(tag.emv.apps[0].label, 'VISA');
    assert.equal(tag.emv.apps[0].knownName, 'Visa Credit/Debit');

    const apduRes = await mgr.sendApdu('00 A4 04 00 0E 32 50 41 59 2E 53 59 53 2E 44 44 46 30 31 00');
    assert.equal(apduRes.ok, true);
    assert.equal(apduRes.swHex, '9000');
  });
});

describe('v1.1.0 Suite 3: MIFARE Classic Value Blocks, Custom Key A/B & NDEF Write', () => {
  it('validates Value Block encoding and runs Format / Increment / Decrement / NDEF Write', async () => {
    const vb = encodeValueBlock(12345, 4);
    assert.deepEqual(decodeValueBlock(vb), { value: 12345, addr: 4 });
    const bad = new Uint8Array(vb); bad[4] ^= 0x01;
    assert.equal(decodeValueBlock(bad), null);

    // Virtual MIFARE Classic 1K with custom Key B on sector 1
    const blocks = Array.from({ length: 64 }, () => new Uint8Array(16));
    const customKey = 'CAFEBABE1234';
    let transferReg = new Uint8Array(16);
    const t = new MockPN532Transport(null);
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 0x00, 0x04, 0x08, 0x04]), parseHex('AABBCCDD')));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2);
        const op = d[0];
        if (op === 0x60 || op === 0x61) {
          const keyHex = fmtHex(d.slice(2, 8)).replace(/\s+/g, '');
          const ok = keyHex === 'FFFFFFFFFFFF' || keyHex === customKey;
          t._enqueue(cmd, new Uint8Array([ok ? 0x00 : 0x14]));
        } else if (op === 0x30) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), blocks[d[1]]));
        } else if (op === 0xA0) {
          blocks[d[1]] = d.slice(2, 18);
          t._enqueue(cmd, new Uint8Array([0x00]));
        } else if (op === 0xC1 || op === 0xC0 || op === 0xC2) {
          const cur = decodeValueBlock(blocks[d[1]]);
          const delta = new DataView(d.buffer, d.byteOffset + 2, 4).getInt32(0, true);
          const next = op === 0xC1 ? cur.value + delta : op === 0xC0 ? cur.value - delta : cur.value;
          transferReg = encodeValueBlock(next, cur.addr);
          t._enqueue(cmd, new Uint8Array([0x00]));
        } else if (op === 0xB0) {
          blocks[d[1]] = new Uint8Array(transferReg);
          t._enqueue(cmd, new Uint8Array([0x00]));
        } else {
          t._enqueue(cmd, new Uint8Array([0x01]));
        }
        return;
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);

    await mgr.formatValueBlock(4, 100, { backupAddr: 4, keyHex: customKey, keyType: 'B' });
    const inc = await mgr.modifyValueBlock(4, 'increment', 25, { keyHex: customKey, keyType: 'B' });
    assert.equal(inc.value, 125);
    const dec = await mgr.modifyValueBlock(4, 'decrement', 40, { keyHex: customKey, keyType: 'B' });
    assert.equal(dec.value, 85);

    const wr = await mgr.writeNdef([{ kind: 'text', lang: 'en', text: 'Classic NDEF' }], { customKeys: [customKey] });
    assert.equal(wr.chip, 'MIFARE Classic 1K');
    const rd = await mgr.readTag({ customKeys: [customKey] });
    assert.equal(rd.records[0].text, 'Classic NDEF');
  });
});

describe('v1.1.0 Suite 4: Pure-JS 3DES & MIFARE Ultralight C (0x1A) Auth', () => {
  it('encrypts/decrypts 2-key 3DES-CBC and completes Ultralight C mutual auth', async () => {
    const key16 = parseHex(ULTRALIGHT_C_DEFAULT_KEY);
    const plain = parseHex('01020304050607081112131415161718');
    const ct = des3CbcEncrypt(plain, key16, new Uint8Array(8));
    assert.deepEqual(des3CbcDecrypt(ct, key16, new Uint8Array(8)), plain);

    // Virtual Ultralight C 0x1A / 0xAF responder
    const rndB = parseHex('A1B2C3D4E5F60718');
    const encRndB = des3CbcEncrypt(rndB, key16, new Uint8Array(8));
    const t = new MockPN532Transport(null);
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2);
        if (d[0] === 0x1A) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 0xAF]), encRndB));
          return;
        }
        if (d[0] === 0xAF && d.length >= 17) {
          const dec = des3CbcDecrypt(d.slice(1, 17), key16, encRndB);
          const gotRndBPrime = dec.slice(8, 16);
          const expRndBPrime = concatBytes(rndB.slice(1), rndB.slice(0, 1));
          if (!equalBytes(gotRndBPrime, expRndBPrime)) {
            t._enqueue(cmd, new Uint8Array([0x14]));
            return;
          }
          const rndA = dec.slice(0, 8);
          const rndAPrime = concatBytes(rndA.slice(1), rndA.slice(0, 1));
          const encRndAPrime = des3CbcEncrypt(rndAPrime, key16, d.slice(9, 17));
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 0x00]), encRndAPrime));
          return;
        }
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);
    assert.equal(await mgr.ultralightCAuth(1, ULTRALIGHT_C_DEFAULT_KEY), true);
    await assert.rejects(() => mgr.ultralightCAuth(1, '00112233445566778899AABBCCDDEEFF'), PN532Error);
  });
});

describe('v1.1.0 Suite 5: Type 1 (Topaz) & Type 3 (FeliCa) NDEF Write + Read', () => {
  it('writes and reads NDEF on Type 1 (Jewel/Topaz)', async () => {
    const mem = new Uint8Array(122);
    const t = new MockPN532Transport(null);
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        const brTy = p.payload[2];
        if (brTy === 0x04) t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 0x0C, 0x00]), parseHex('11223344')));
        else t._enqueue(cmd, new Uint8Array([0x00]));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2);
        if (d[0] === 0x53) { mem[d[1]] = d[2]; t._enqueue(cmd, new Uint8Array([0x00])); return; }
        if (d[0] === 0x00) { t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), mem)); return; }
      }
      return origWrite(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);
    const wr = await mgr.writeNdef([{ kind: 'text', lang: 'en', text: 'Topaz OK' }]);
    assert.ok(wr.chip.includes('Topaz'));
    const rd = await mgr.readTag();
    assert.equal(rd.records[0].text, 'Topaz OK');
  });

  it('writes and reads NDEF on Type 3 (FeliCa)', async () => {
    const blocks = Array.from({ length: 16 }, () => new Uint8Array(16));
    const idm = parseHex('0102030405060708');
    const t = new MockPN532Transport(null);
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        const brTy = p.payload[2];
        if (brTy === 0x01) {
          const polRes = concatBytes(new Uint8Array([18, 0x01]), idm, new Uint8Array(8));
          t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01]), polRes));
        } else t._enqueue(cmd, new Uint8Array([0x00]));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2); // [len, cmd, idm(8), nSvc, svc(2), nBlk, blkList(2), ...]
        const fCmd = d[1];
        const blkNum = d[15];
        if (fCmd === 0x08) {
          blocks[blkNum] = d.slice(16, 32);
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 12, 0x09]), idm, new Uint8Array([0x00, 0x00])));
          return;
        }
        if (fCmd === 0x06) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 29, 0x07]), idm, new Uint8Array([0x00, 0x00, 0x01]), blocks[blkNum]));
          return;
        }
      }
      return origWrite(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);
    const wr = await mgr.writeNdef([{ kind: 'uri', prefix: 'https://', uri: 'felica.example' }]);
    assert.ok(wr.chip.includes('FeliCa'));
    const rd = await mgr.readTag();
    assert.equal(rd.records[0].full_uri, 'https://felica.example');
  });
});
