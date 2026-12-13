// Comprehensive Automated Test Suite for Field532 (JS Core) | Adam Risi <ajrisi@gmail.com>
// Run with: node --test tests/test_web_core.mjs

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { parseHex, fmtHex, fmtHexCompact, equalBytes, NTAG_PROFILES } from '../js/constants.js';
import { PN532Driver, PN532Error, buildPn532Frame, parsePn532Frame } from '../js/pn532.js';
import { MockPN532Transport, MockNTAG215 } from '../js/transports.js';
import { encodeRecords, decodeRecords, wrapNdefTlv, unwrapNdefTlv, inspectType2TlvLayout, getFactoryLockControlTlv, parseCustomLockControlTlv, LOCK_CONTROL_TLV_PRESETS, decodeControlTlvValue, encodeRawNdefMessage, TNF_WELL_KNOWN } from '../js/ndef.js';
import { TagManager, exportTagJson, importTagJson, exportRawBinary, importRawBinary, canExportFlipperNfc, exportFlipperNfc, importFlipperNfc, importMctOrEml, importPicopass, diffTags, encodeValueBlock, decodeValueBlock, detectHiddenTrailingData, detectAmiiboKeyFile, detectMultiTagBundle, summarizeMultiTagBundle, importBundleSlot, unpackAmiiboBundle, parseType2Header, extractTagCredentials } from '../js/tags.js';
import { loadAmiiboKeys, encryptAmiibo, decryptAmiibo, verifyAmiibo, rekeyAmiiboUid, deriveNtag215Password, computeBcc, parseDecryptedAmiibo, AMIIBO_APP_NAMES } from '../js/amiibo_crypto.js';
import { createKeyVault, registerKeyProvider, getKeyProviders, KEY_VAULT_STORAGE_KEY } from '../js/key_vault.js';
import { deriveBambuKeys, encodeBambuTag, encodeOpenSpoolNdefRecord, encodeOpenTag3DNdefRecord, encodeAnycubicAcePages, encodeCrealityCfsBlocks, detectFilamentTag } from '../js/filament_tags.js';
import { CardEmulator } from '../js/emulator.js';
import { describeType2Byte, describeType2PageRole, describeMifareClassicByte, getActiveType2MirrorLayout } from '../js/memdocs.js';
import { renderMarkdown } from '../js/markdown.js';
import { RECORD_DOCS, COMMON_FIELD_DOCS, CHIP_DOCS, TAG_FAMILY_DOCS } from '../js/ndefdocs.js';
import { des3CbcEncrypt, des3CbcDecrypt, desRetailMac, ULTRALIGHT_C_DEFAULT_KEY } from '../js/des3.js';
import { inspectDesfire, parseSunParameters, desfireAuthAes, desfireAuthLegacyDes3, desfireReadData, desfireWriteData, desfireGetValue, decodeDesfireKeySettings, verifyNtag424Sun, buildNtag424SdmSettings, configureNtag424Sdm } from '../js/desfire.js';
import { decodeStatusWord, parseBerTlv, inspectEmvPpse, readEmvPublicData } from '../js/iso7816.js';
import { getRfGain, setRfGain, buildBlock0, sendRawIso14443A, unlockGen1aMagic, writeMagicUid, readGen1aBackdoorDump, writeGen1aBlock, CIU_RF_CFG, CIU_TX_MODE, CIU_RX_MODE, CIU_BIT_FRAMING } from '../js/ciuhacks.js';
import { runPn532SelfTest, formatSelfTestReport } from '../js/selftest.js';
import {
  encodeAccessBits, buildSectorTrailer, computeMadCrc8, buildMad1NdefLayout, parseKeyDictionary, parseMultiKeyDictionary,
  TRAILER_ACCESS_PRESETS, MIFARE_PUBLIC_KEY_LISTS, getBuiltInMifareKeyList, OTHER_CHIP_FACTORY_DEFAULTS, formatKeyListAsDic,
} from '../js/mifare_tools.js';
import { aes128EncryptBlock, aes128DecryptBlock, aes128CbcEncrypt, aes128Cmac, verifyEcdsaSecp128r1, verifyEcdsaSecp192r1, verifyNxpOriginalitySignature, sha256Hex, sha1Hex, hmacSha256, deriveAn10922Aes128Key, deriveDiversifiedMifareKey } from '../js/crypto_extra.js';
import {
  NTAG22X_ZERO_KEY_HEX, NTAG22X_CHIPS, identifyNtag22xFromVersion,
  encodeNtag22xKeyPages, decodeNtag22xKeyPages, ntag224AuthAes,
  decodeNtag22xTtStatus, parseNtag22xTtMirrorAscii, computeNtag22xSunCmac,
  buildNtag22xSunTemplate, generateNtag22xSunTap, extractNtag22xSunFromUrl,
  verifyNtag22xSunUrl, AN12998_DEMO_UID_HEX, AN12998_DEMO_SIG48_HEX, MockNTAG22xDNA, identifyType2FromVersion, decodeNtag213TtStatus, ultralightAesAuth, ultralightAesTransceive, computeUltralightAesMac, MockUltralightAES,
} from '../js/ntag22x.js';
import { classifyIncomingApdu, parseResponderRules, summarizeReaderPosture, formatHoneypotReport, ReaderHoneypot } from '../js/reader_honeypot.js';
import { FIELD532_VERSION, buildPcapFromLogs, buildSealedEvidenceBundle, verifySealedEvidenceBundle, analyzeBadgeFleet, runAirGapAudit } from '../js/forensics_lab.js';
import { SEQUENCER_PRESETS, parseSequencerScript, runProtocolSequence, NDEF_BOUNDARY_VECTORS, buildNdefBoundaryVector } from '../js/sequencer.js';
import { computeTimingStats, runTimingProfiler, runRfShmooPlot, samplePerimeterStatus, exportPerimeterEvents } from '../js/rf_profiler.js';
import {
  sampleExternalRfField, encodeMorse, transmitOokMorse, transmitOokData, decodeOokBitStream, receiveOokMessage,
  sweepAntennaImpedance, getCwConductance, setCwConductance,
  readNtagI2cSram, writeNtagI2cSram, triggerGpioRule, harvestCardEntropy, shannonEntropy,
  benchmarkRfCoupling, readTagTamperStatus, testWalletShielding,
} from '../js/labs.js';
import {
  APPLE_ECP_PRESETS, buildAppleEcp2Frame, decodeAppleEcpFrame, sendAppleEcpFrame, sendEcpAndPollCycle,
  packStegoVault, unpackStegoVault, writeStegoVaultToTag, readStegoVaultFromTag,
  scanSmartcardAppletsAndForensics, decodeFeliCaTransitBlock, readFeliCaTransitHistory,
  checkDualLaunchKey, HARMONIC_FREQUENCIES, transmitRhythmBeacon,
} from '../js/labs_strange.js';
import { runDeepTagForensics, formatForensicsReport } from '../js/forensics.js';
import {
  crc32Hex, encryptLinkPayload, decryptLinkPayload,
  formatShortAuthString, packFileBundle, unpackFileBundle,
  sendFileOverDep, receiveFileOverDep,
  sendChatOverDep, receiveChatOverDep,
  benchmarkTwoUnitLink, respondTwoUnitPing,
  dockingPingStep, runDockingBeaconTarget,
} from '../js/p2p_link.js';
import { CMD_IN_JUMP_FOR_DEP, CMD_TG_SET_DATA } from '../js/constants.js';
import { decodeCbor, parseX509CertificateDer, decodePaceCardAccess, inspectFido2Card, inspectOpenPgpCard, inspectPivCard, inspectEPassportCard, inspectSeosCard, inspectCalypsoCard, inspectMifarePlusLevel, computeMrzCheckDigit, deriveBacKeysFromMrz, authenticateEPassportBac, inspectSecurityCardDeep } from '../js/security_cards.js';
import { crc8Radio, buildRadioPacket, parseRadioPacketBits, decodeMorseTimings, transmitHarmonicPacket, receiveHarmonicData } from '../js/labs_radio.js';
import { CMD_IN_LIST_PASSIVE_TARGET, CMD_IN_DATA_EXCHANGE, CMD_IN_COMMUNICATE_THRU, CMD_READ_REGISTER, CMD_WRITE_REGISTER, CMD_TG_INIT_AS_TARGET, CMD_TG_GET_DATA, concatBytes } from '../js/constants.js';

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

  it('handles libnfc PN532 quirks: timeout ACK abort, 0x7F error frame, Type B/FeliCa InitiatorData, MI chaining, LowVbat connect retry & ATS bounds', async () => {
    const ACK = parseHex('0000FF00FF00');
    const ERR7F = parseHex('0000FF01FF7F8100');
    const t = new MockPN532Transport(new MockNTAG215());
    const origW = t.write.bind(t);
    let samTries = 0;
    let ackCount = 0;
    let seenTypeBParams = null;
    let seenFelicaParams = null;
    let miStep = 0;
    let triggerTimeout = false;
    let trigger7F = false;

    t.write = async (bytes) => {
      if (equalBytes(bytes, ACK)) { ackCount++; return; }
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      // Simulate first SAMConfiguration timing out on waking LowVbat board
      if (cmd === 0x14 && samTries === 0) {
        samTries++;
        t._pushBytes(ACK); // ACK arrives, response never comes -> triggers abort ACK + retry!
        return;
      }
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        if (triggerTimeout) {
          triggerTimeout = false;
          t._pushBytes(ACK); // ACK only -> response timeout -> must send abort ACK
          return;
        }
        if (trigger7F) {
          trigger7F = false;
          t._pushBytes(ACK);
          t._pushBytes(ERR7F);
          return;
        }
        const brTy = p.payload[2];
        if (brTy === 0x03) {
          seenTypeBParams = p.payload.slice(3);
          t._enqueue(cmd, new Uint8Array([0x00]));
          return;
        }
        if (brTy === 0x01) {
          seenFelicaParams = p.payload.slice(3);
          t._enqueue(cmd, new Uint8Array([0x00]));
          return;
        }
        // Return single target with SAK=0x20 and truncated/oversized ATS byte (must not corrupt parse)
        if (p.payload[1] === 2 && brTy === 0x00) {
          t._enqueue(cmd, parseHex('01 01 0004 20 04 11223344 99'));
          return;
        }
      }
      if (cmd === CMD_IN_DATA_EXCHANGE && miStep > 0) {
        if (miStep === 1) {
          miStep = 2;
          t._enqueue(cmd, concatBytes(new Uint8Array([0x40]), parseHex('DEADBEEF'))); // MI=1
          return;
        }
        if (miStep === 2) {
          miStep = 0;
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), parseHex('CAFEBABE9000'))); // MI=0
          return;
        }
      }
      return origW(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    assert.equal(samTries, 1);
    assert.ok(ackCount >= 2); // initial abortAndWakeup + retry abort

    // 1. Timeout sends abort ACK
    const beforeAcks = ackCount;
    triggerTimeout = true;
    await assert.rejects(() => drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 120), /Timeout/);
    assert.equal(ackCount, beforeAcks + 1);

    // 2. 0x7F application error frame throws PN532Error(code=0x7F) instead of Unexpected TFI
    trigger7F = true;
    await assert.rejects(
      () => drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 200),
      (err) => err instanceof PN532Error && err.code === 0x7F && err.message.includes('0x7F'),
    );

    // 3. Auto-supplied InitiatorData for Type B (AFI=0x00) and FeliCa (5B Polling)
    await drv.inListPassiveTarget(1, 0x03);
    assert.equal(fmtHex(seenTypeBParams), '00');
    await drv.inListPassiveTarget(1, 0x01);
    assert.equal(fmtHex(seenFelicaParams), '00 FF FF 01 00');

    // 4. ATS bounds check on SAK=0x20 with invalid/oversized TL byte (does not corrupt or throw)
    const guarded = await drv.inListPassiveTarget(2, 0x00);
    assert.equal(guarded.length, 1);
    assert.equal(fmtHex(guarded[0].uid), '11 22 33 44');
    assert.equal(guarded[0].ats.length, 0);

    // 5. ISO-DEP MI=1 chaining auto-drain
    miStep = 1;
    const ex = await drv.inDataExchange(1, parseHex('00B0000000'));
    assert.equal(ex.status, 0);
    assert.equal(ex.chained, true);
    assert.equal(fmtHex(ex.data), 'DE AD BE EF CA FE BA BE 90 00');

    // 6. Self-test Check #6 reports actual Targets=1 from GetGeneralStatus (externalRfField/nbTg)
    const rep = await runPn532SelfTest(drv);
    const stChk = rep.checks.find((c) => c.id === 'gen_status');
    assert.ok(stChk.detail.includes('Targets=1'), `Expected Targets=1, got: ${stChk.detail}`);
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

  it('renders Markdown README cleanly for the in-app README tab (including Labs table pipes, nested lists, TOC slugs & mailto)', async () => {
    const html = renderMarkdown('# Field532\n\nCreated by **Adam Risi** ([mail](mailto:ajrisi@gmail.com)) with `PN532`.\n\n| A | B |\n| --- | --- |\n| 1 | `0x01 \\|\\| UID` |\n\n1. First\n   * Sub A\n2. Second\n\n```bash\necho hi\n```');
    assert.ok(html.includes('<h1 id="field532"'));
    assert.ok(html.includes('<strong>Adam Risi</strong>'));
    assert.ok(html.includes('href="mailto:ajrisi@gmail.com"'));
    assert.ok(html.includes('<code>PN532</code>'));
    assert.ok(html.includes('<td><code>0x01 || UID</code></td>'));
    assert.ok(html.includes('<ol class="md-list"><li>First<ul class="md-list"><li>Sub A</li></ul></li><li>Second</li></ol>'));
    assert.ok(html.includes('<table class="md-table">'));
    assert.ok(html.includes('<pre class="md-pre">'));

    const fsMod = await import('node:fs');
    const readmeMd = fsMod.readFileSync(new URL('../README.md', import.meta.url), 'utf8');
    const fullHtml = renderMarkdown(readmeMd);
    const tables = [...fullHtml.matchAll(/<table class="md-table"><thead><tr>(.*?)<\/tr><\/thead><tbody>(.*?)<\/tbody><\/table>/gs)];
    assert.equal(tables.length, 3);
    for (const tbl of tables) {
      const colCount = [...tbl[1].matchAll(/<th>/g)].length;
      const rows = [...tbl[2].matchAll(/<tr>(.*?)<\/tr>/gs)];
      for (const r of rows) {
        assert.equal([...r[1].matchAll(/<td>/g)].length, colCount);
      }
    }
    const ids = new Set([...fullHtml.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
    for (const link of fullHtml.matchAll(/<a href="#([^"]*)"/g)) {
      assert.ok(ids.has(link[1]), `Missing README heading anchor #${link[1]}`);
    }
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
        // Real Topaz RALL (0x00) prepends 2 header bytes [HR0=0x11, HR1=0x00] before memory [0x00..0x77]
        if (d[0] === 0x00) { t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 0x11, 0x00]), mem.slice(0, 120))); return; }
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

describe('v1.1.0 Suite 6: Universal Save & Load File System (.json, .nfc, .bin/.mfd/.ndef)', () => {
  it('round-trips lossless Field532 JSON across DESFire, EMV, and MIFARE Classic metadata', () => {
    const sample = {
      protocol: 'ISO14443-4',
      chip: 'MIFARE DESFire EV2 4K',
      family: 'desfire',
      uid: '04 11 22 33 44 55 66',
      uid_compact: '04112233445566',
      atqa: '03 44',
      sak: '0x20',
      user_bytes: 4096,
      used_bytes: 16,
      ndef_hex: fmtHex(encodeRecords([{ kind: 'text', lang: 'en', text: 'DESFire' }])),
      desfire: { chip: 'MIFARE DESFire EV2 4K', freeMemory: 3072, applications: [{ aid: '010203', files: [] }] },
      emv: { apps: [{ aid: 'A0000000031010', label: 'VISA', knownName: 'Visa Credit/Debit', priority: 1 }] },
    };
    const json = exportTagJson(sample);
    const loaded = importTagJson(json);
    assert.equal(loaded.chip, sample.chip);
    assert.equal(loaded.uid_compact, '04112233445566');
    assert.equal(loaded.desfire.freeMemory, 3072);
    assert.equal(loaded.emv.apps[0].label, 'VISA');
    assert.equal(loaded.records[0].text, 'DESFire');
  });

  it('round-trips MIFARE Classic 1K in both Flipper .nfc and raw .mfd binary formats', () => {
    const raw = new Uint8Array(1024);
    raw.set(parseHex('DEADBEEF'), 0); // UID
    raw[4] = 0xDE ^ 0xAD ^ 0xBE ^ 0xEF; // BCC
    raw[5] = 0x08; // SAK
    raw.set(parseHex('0004'), 6); // ATQA
    const ndefTlv = wrapNdefTlv(encodeRecords([{ kind: 'uri', prefix: 'https://', uri: 'field532.dev' }]));
    raw.set(ndefTlv, 4 * 16); // Sector 1 Block 4

    const fromBin = importRawBinary(raw, 'card.mfd');
    assert.equal(fromBin.chip, 'MIFARE Classic 1K');
    assert.equal(fromBin.sectors.length, 16);
    assert.equal(fromBin.records[0].full_uri, 'https://field532.dev');

    const binBack = exportRawBinary(fromBin);
    assert.equal(binBack.length, 1024);
    assert.ok(equalBytes(binBack.slice(0, 4), parseHex('DEADBEEF')));

    const nfcTxt = exportFlipperNfc(fromBin);
    assert.ok(nfcTxt.includes('Mifare Classic type: 1K'));
    assert.ok(nfcTxt.includes('Block 4:'));
    const fromNfc = importFlipperNfc(nfcTxt);
    assert.equal(fromNfc.chip, 'MIFARE Classic 1K');
    assert.equal(fromNfc.records[0].full_uri, 'https://field532.dev');
  });

  it('imports raw .bin (NTAG215 540B) and raw .ndef files cleanly', () => {
    const ntag = new MockNTAG215();
    const raw540 = concatBytes(...ntag.pages);
    const loaded = importRawBinary(raw540, 'dump.bin');
    assert.equal(loaded.chip, 'NTAG215');
    assert.equal(loaded.pages.length, 135);

    const ndefBytes = encodeRecords([{ kind: 'text', lang: 'en', text: 'Raw NDEF' }]);
    const loadedNdef = importRawBinary(ndefBytes, 'payload.ndef');
    assert.equal(loadedNdef.family, 'ndef');
    assert.equal(loadedNdef.records[0].text, 'Raw NDEF');
  });
});

describe('v1.1.0 Suite 7: PN532 CIU Power Tricks & FeliCa IDm Emulation', () => {
  it('reads/sets CIU RF Gain (0x6316), computes Block 0 BCC, and restores CIU registers on raw ISO 14443-A', async () => {
    const regs = new Map([[CIU_RF_CFG, 0x48], [CIU_TX_MODE, 0x80], [CIU_RX_MODE, 0x80], [CIU_BIT_FRAMING, 0x00]]);
    const t = new MockPN532Transport(null);
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_READ_REGISTER) {
        const out = [];
        for (let i = 1; i + 1 < p.payload.length; i += 2) {
          const addr = (p.payload[i] << 8) | p.payload[i + 1];
          out.push(regs.get(addr) ?? 0);
        }
        t._enqueue(cmd, new Uint8Array(out));
        return;
      }
      if (cmd === CMD_WRITE_REGISTER) {
        for (let i = 1; i + 2 < p.payload.length; i += 3) {
          const addr = (p.payload[i] << 8) | p.payload[i + 1];
          regs.set(addr, p.payload[i + 2]);
        }
        t._enqueue(cmd, new Uint8Array(0));
        return;
      }
      if (cmd === CMD_IN_COMMUNICATE_THRU) {
        const frame = p.payload.slice(1);
        if (frame.length === 1 && frame[0] === 0x40) t._enqueue(cmd, new Uint8Array([0x00, 0x0A]));
        else if (frame.length === 1 && frame[0] === 0x43) t._enqueue(cmd, new Uint8Array([0x00, 0x0A]));
        else t._enqueue(cmd, new Uint8Array([0x00, 0x0A]));
        return;
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);

    const g0 = await getRfGain(drv);
    assert.equal(g0.code, 0x40);
    const g1 = await setRfGain(drv, 0x70);
    assert.equal(g1.code, 0x70);
    assert.equal(regs.get(CIU_RF_CFG), 0x78);

    const b0 = buildBlock0('01020304', '08', '0400');
    assert.equal(b0.length, 16);
    assert.equal(b0[4], 0x01 ^ 0x02 ^ 0x03 ^ 0x04);

    const rawRes = await sendRawIso14443A(drv, '26', { txCrc: false, rxCrc: false, txLastBits: 7 });
    assert.equal(rawRes.status, 0);
    assert.equal(regs.get(CIU_TX_MODE), 0x80);
    assert.equal(regs.get(CIU_BIT_FRAMING), 0x00);

    const ul = await unlockGen1aMagic(drv);
    assert.equal(ul.unlocked, true);

    const wr = await writeMagicUid(drv, { mode: 'gen1a', uidHex: 'AABBCCDD', sakHex: '08', atqaHex: '0400' });
    assert.equal(wr.mode, 'gen1a');
    assert.equal(wr.bcc, '0x' + (0xAA ^ 0xBB ^ 0xCC ^ 0xDD).toString(16).toUpperCase().padStart(2, '0'));
  });

  it('supports FeliCa custom 8-byte IDm + 8-byte PMm emulation in CardEmulator', async () => {
    let seenFelicaParams = null;
    const t = new MockPN532Transport(null);
    const origWrite = t.write.bind(t);
    const drv = new PN532Driver();
    const emu = new CardEmulator(drv);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_TG_INIT_AS_TARGET) {
        seenFelicaParams = p.payload.slice(8, 26); // 18-byte FeliCa params
        emu._stopRequested = true;
        t._enqueue(cmd, new Uint8Array([0x01, 0x00]));
        return;
      }
      if (cmd === CMD_TG_GET_DATA) {
        t._enqueue(cmd, new Uint8Array([0x29]));
        return;
      }
      return origWrite(bytes);
    };
    await drv.connect(t);
    await emu.start(new Uint8Array(0), {
      protocol: 'felica',
      felicaIdmHex: '01FE112233445566',
      felicaPmmHex: '0102030405060708',
    });
    await emu._loopPromise;
    await emu.stop();
    assert.ok(seenFelicaParams);
    assert.equal(fmtHex(seenFelicaParams.slice(0, 8)), '01 FE 11 22 33 44 55 66');
    assert.equal(fmtHex(seenFelicaParams.slice(8, 16)), '01 02 03 04 05 06 07 08');
  });
});

describe('v1.1.0 Suite 8: Protocol Edge-Case Coverage & 12-Point Safe PN532 Device Self-Test', () => {
  it('writes NDEF to Type 4 (ISO 14443-4 UPDATE BINARY), verifies single-page & erase safety guards', async () => {
    // 1. Type 4 NDEF write (SELECT NDEF App -> SELECT E104 -> UPDATE BINARY)
    const mem = new Uint8Array(256);
    const t4 = new MockPN532Transport(null);
    const origW = t4.write.bind(t4);
    t4.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        t4._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 0x03, 0x44, 0x20, 0x04]), parseHex('12345678')));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const apdu = p.payload.slice(2);
        if (apdu[1] === 0xA4) { t4._enqueue(cmd, parseHex('009000')); return; }
        if (apdu[1] === 0xD6) {
          const off = (apdu[2] << 8) | apdu[3];
          const lc = apdu[4];
          mem.set(apdu.slice(5, 5 + lc), off);
          t4._enqueue(cmd, parseHex('009000'));
          return;
        }
      }
      return origW(bytes);
    };
    const drv4 = new PN532Driver();
    await drv4.connect(t4);
    const mgr4 = new TagManager(drv4);
    const w4 = await mgr4.writeNdef([{ kind: 'text', lang: 'en', text: 'Type4 OK' }]);
    assert.ok(w4.chip.includes('Type 4'));
    const nlen = (mem[0] << 8) | mem[1];
    assert.equal(decodeRecords(mem.slice(2, 2 + nlen))[0].text, 'Type4 OK');

    // 2. Type 2 writeSinglePage protection + eraseTag
    const t2 = new MockPN532Transport(new MockNTAG215());
    const drv2 = new PN532Driver();
    await drv2.connect(t2);
    const mgr2 = new TagManager(drv2);
    await assert.rejects(() => mgr2.writeSinglePage(0, 'AABBCCDD'), PN532Error);
    await assert.rejects(() => mgr2.writeSinglePage(3, 'AABBCCDD'), PN532Error);
    await mgr2.writeSinglePage(10, '11223344');
    const er = await mgr2.eraseTag({ formatNdef: true });
    assert.equal(er.formatted, true);
    const afterErase = await mgr2.readTag();
    assert.equal(afterErase.records.length, 0);
  });

  it('covers Gen2 CUID Block 0 write, Gen1a backdoor dump/write, MIFARE trailer guard & writable Type 4 emulation', async () => {
    // 1. buildBlock0 validation
    assert.throws(() => buildBlock0('010203'), /4-byte UID/);
    assert.throws(() => buildBlock0('01020304', '0808'), /SAK/);
    assert.throws(() => buildBlock0('01020304', '08', '04'), /ATQA/);

    // 2. MIFARE Classic Gen2 Block 0 + writeMifareBlock trailer guard + Gen1a backdoor dump/write
    const blocks = Array.from({ length: 64 }, (_, i) => new Uint8Array(16).fill(i));
    blocks[0].set(parseHex('11223344'), 0);
    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 0x00, 0x04, 0x08, 0x04]), parseHex('11223344')));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2);
        if (d[0] === 0x60 || d[0] === 0x61) { t._enqueue(cmd, new Uint8Array([0x00])); return; }
        if (d[0] === 0xA0) { blocks[d[1]] = d.slice(2, 18); t._enqueue(cmd, new Uint8Array([0x00])); return; }
      }
      if (cmd === CMD_IN_COMMUNICATE_THRU) {
        const d = p.payload.slice(1);
        if (d[0] === 0x30) { t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), blocks[d[1]])); return; }
        t._enqueue(cmd, new Uint8Array([0x00, 0x0A]));
        return;
      }
      return origW(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);

    // Gen2 CUID Block 0 write
    const g2 = await writeMagicUid(drv, { mode: 'gen2', uidHex: 'CAFEBABE', sakHex: '08', atqaHex: '0400' });
    assert.equal(g2.mode, 'gen2');
    assert.ok(equalBytes(blocks[0].slice(0, 4), parseHex('CAFEBABE')));

    // MIFARE writeMifareBlock safety guard on Block 0 and sector trailer (Block 7)
    await assert.rejects(() => mgr.writeMifareBlock(0, '00'.repeat(16)), PN532Error);
    await assert.rejects(() => mgr.writeMifareBlock(7, '00'.repeat(16)), PN532Error);
    const wb = await mgr.writeMifareBlock(4, 'AA'.repeat(16));
    assert.equal(wb.block, 4);

    // Gen1a backdoor dump + block write
    const dump = await readGen1aBackdoorDump(drv);
    assert.equal(dump.length, 1024);
    const gw = await writeGen1aBlock(drv, 5, 'BB'.repeat(16));
    assert.equal(gw.block, 5);

    // Writable Type 4 CardEmulator UPDATE BINARY
    const emu = new CardEmulator(drv);
    emu.writable = true;
    const st = { selected: 'ndef' };
    const newNdef = encodeRecords([{ kind: 'text', lang: 'en', text: 'PhoneWrote' }]);
    const fullFile = concatBytes(new Uint8Array([(newNdef.length >> 8) & 0xFF, newNdef.length & 0xFF]), newNdef);
    const updApdu = concatBytes(new Uint8Array([0x00, 0xD6, 0x00, 0x00, fullFile.length]), fullFile);
    const updResp = emu.handleApdu(updApdu, st);
    assert.equal(fmtHex(updResp), '90 00');
    assert.equal(decodeRecords(emu.ndefBytes)[0].text, 'PhoneWrote');
  });

  it('runs the full 12-point safe PN532 hardware self-test and formats a complete diagnostic report', async () => {
    const t = new MockPN532Transport(new MockNTAG215());
    const drv = new PN532Driver();
    await drv.connect(t);
    const origRfCfg = t.registers[CIU_RF_CFG];
    const report = await runPn532SelfTest(drv);
    assert.equal(report.verdict, 'PASS');
    assert.equal(report.summary.total, 12);
    assert.equal(report.summary.passed, 12);
    assert.equal(report.summary.failed, 0);
    // Verify every check includes a self-documenting tooltip with Test & Expected output
    for (const c of report.checks) {
      assert.ok(c.tooltip && c.tooltip.includes('Test:') && c.tooltip.includes('Expected:'), `Missing tooltip on ${c.id}`);
    }
    // Verify CIU_RFCfg was restored to its exact original value
    assert.equal(t.registers[CIU_RF_CFG], origRfCfg);
    const txt = formatSelfTestReport(report);
    assert.ok(txt.includes('PN532 Hardware Diagnostic & Self-Test Report'));
    assert.ok(txt.includes('Verdict   : PASS'));
    assert.ok(txt.includes('[PASS] Diagnose Internal ROM Test (0x01)'));

    // Verify third-party/clone PN532 returning 0xFF on ROM checksum produces WARN (PASS_WITH_WARNINGS), not hard FAIL
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      try {
        const p = parsePn532Frame(bytes);
        if (p.payload[0] === 0x00 && p.payload[1] === 0x01) {
          t._enqueue(0x00, new Uint8Array([0xFF]));
          return;
        }
      } catch {}
      return origW(bytes);
    };
    const cloneReport = await runPn532SelfTest(drv);
    assert.equal(cloneReport.verdict, 'PASS_WITH_WARNINGS');
    const romChk = cloneReport.checks.find((c) => c.id === 'diag_rom');
    assert.equal(romChk.status, 'warn');
    assert.ok(romChk.detail.includes('0xFF'));
  });
});

describe('v1.1.0 Suite 9: MIFARE Tools, Crypto Primitives, ISO 14443-B & Multi-Tag Anti-Collision', () => {
  it('encodes MIFARE Sector Trailers, MAD1 CRC8 layout, and parses key dictionaries', () => {
    // Factory transport access bits: b0=000, b1=000, b2=000, trailer=001 -> FF 07 80
    const acc = encodeAccessBits([[0, 0, 0], [0, 0, 0], [0, 0, 0], [0, 0, 1]]);
    assert.equal(fmtHex(acc), 'FF 07 80');
    const tr = buildSectorTrailer({ keyAHex: 'FFFFFFFFFFFF', keyBHex: 'A0A1A2A3A4A5', gpb: 0x69 });
    assert.equal(tr.length, 16);
    assert.equal(tr[9], 0x69);

    const mad = buildMad1NdefLayout({ keyBHex: 'FFFFFFFFFFFF', ndefSectors: 15 });
    assert.equal(mad.block1.length, 16);
    assert.equal(mad.block2.length, 16);
    assert.equal(mad.sec0Trailer[9], 0xC1);
    assert.equal(mad.ndefTrailer[9], 0x40);
    assert.equal(mad.block1[0], mad.crc);

    const dict = parseKeyDictionary('# Flipper dict\nFFFFFFFFFFFF\na0a1a2a3a4a5 # MAD\nFFFFFFFFFFFF\nINVALID\nD3F7D3F7D3F7\n');
    assert.deepEqual(dict, ['FFFFFFFFFFFF', 'A0A1A2A3A4A5', 'D3F7D3F7D3F7']);
  });

  it('passes official FIPS-197 AES-128, RFC 4493 AES-CMAC, and secp128r1 ECDSA test vectors', () => {
    // FIPS 197 Appendix B
    const key = parseHex('2b7e151628aed2a6abf7158809cf4f3c');
    const pt = parseHex('3243f6a8885a308d313198a2e0370734');
    const ct = aes128EncryptBlock(pt, key);
    assert.equal(fmtHex(ct).replace(/\s+/g, ''), '3925841D02DC09FBDC118597196A0B32');
    assert.ok(equalBytes(aes128DecryptBlock(ct, key), pt));

    // RFC 4493 Example 1 (empty message)
    const mac0 = aes128Cmac(key, new Uint8Array(0));
    assert.equal(fmtHex(mac0).replace(/\s+/g, ''), 'BB1D6929E95937287FA37D129B756746');

    // RFC 4493 Example 2 (16-byte message)
    const mac16 = aes128Cmac(key, parseHex('6bc1bee22e409f96e93d7e117393172a'));
    assert.equal(fmtHex(mac16).replace(/\s+/g, ''), '070A16B46B4D4144F79BDD9DD04A287C');

    // ECDSA secp128r1 rejects invalid/tampered signature cleanly
    assert.equal(verifyEcdsaSecp128r1(parseHex('04112233445566'), new Uint8Array(32).fill(1), parseHex('04494E1A386D3D3CFE3DC10E5DE68A499B1C202DB5B132393E89ED19FE5BE8BC61')), false);
  });

  it('supports ISO 14443-B Type 4B read/write and Multi-Tag Anti-Collision (MaxTg=2)', async () => {
    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    const mem = new Uint8Array(128);
    let multiMode = true;
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        const maxTg = p.payload[1];
        const brTy = p.payload[2];
        if (multiMode && maxTg === 2 && brTy === 0x00) {
          // Return 2 simultaneous ISO 14443-A targets
          const tg1 = concatBytes(new Uint8Array([0x01, 0x00, 0x44, 0x00, 0x04]), parseHex('11223344'));
          const tg2 = concatBytes(new Uint8Array([0x02, 0x00, 0x04, 0x08, 0x04]), parseHex('55667788'));
          t._enqueue(cmd, concatBytes(new Uint8Array([0x02]), tg1, tg2));
          return;
        }
        if (brTy === 0x03) {
          // ISO 14443-B ATQB: [tg=1, 0x50, PUPI(4), AppData(4), ProtoInfo(3), attribLen=0]
          const atqb = concatBytes(new Uint8Array([0x01, 0x01, 0x50]), parseHex('AABBCCDD0000000000000000'));
          t._enqueue(cmd, atqb);
          return;
        }
        t._enqueue(cmd, new Uint8Array([0x00]));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const apdu = p.payload.slice(2);
        if (apdu[1] === 0xA4) { t._enqueue(cmd, parseHex('009000')); return; }
        if (apdu[1] === 0xD6) {
          const off = (apdu[2] << 8) | apdu[3];
          mem.set(apdu.slice(5, 5 + apdu[4]), off);
          t._enqueue(cmd, parseHex('009000'));
          return;
        }
        if (apdu[1] === 0xB0) {
          const off = (apdu[2] << 8) | apdu[3];
          const le = apdu[4] || 16;
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), mem.slice(off, off + le), parseHex('9000')));
          return;
        }
      }
      return origW(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);

    const multi = await mgr.scanMultiTargets();
    assert.equal(multi.length, 2);
    assert.equal(multi[0].uid_compact, '11223344');
    assert.equal(multi[1].uid_compact, '55667788');

    multiMode = false;
    const w4b = await mgr.writeNdef([{ kind: 'text', lang: 'en', text: 'Type4B OK' }]);
    assert.ok(w4b.chip.includes('Type 4'));
    const r4b = await mgr.readTag();
    assert.equal(r4b.protocol, 'ISO14443-B');
    assert.equal(r4b.records[0].text, 'Type4B OK');
  });
});

describe('v1.1.0 Suite 10: Smartcard & Extended Protocols (DESFire AES Auth/R/W, NTAG 424 SUN Verify, EMV Records, EV1/I2C, FeliCa Services)', () => {
  it('completes DESFire AES-128 mutual auth (0xAA/0xAF), ReadData/WriteData, and NTAG 424 DNA SUN verification', async () => {
    const keyHex = '00112233445566778899AABBCCDDEEFF';
    const key = parseHex(keyHex);
    const rndB = parseHex('102030405060708090A0B0C0D0E0F001');
    const rndA = parseHex('A1B2C3D4E5F60718293A4B5C6D7E8F90');
    const encRndB = aes128CbcEncrypt(rndB, key, new Uint8Array(16));
    let fileBuf = new Uint8Array(32);

    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const apdu = p.payload.slice(2);
        const ins = apdu[1];
        if (ins === 0xAA) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), encRndB, parseHex('91AF')));
          return;
        }
        if (ins === 0xAF) {
          const token = apdu.slice(5, 37);
          const rndAPrime = concatBytes(rndA.slice(1), rndA.slice(0, 1));
          const reply = aes128CbcEncrypt(rndAPrime, key, token.slice(16, 32));
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), reply, parseHex('9100')));
          return;
        }
        if (ins === 0x3D) {
          fileBuf = apdu.slice(12, 12 + (apdu[4] - 7));
          t._enqueue(cmd, parseHex('009100'));
          return;
        }
        if (ins === 0xBD) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), fileBuf, parseHex('9100')));
          return;
        }
        t._enqueue(cmd, parseHex('009100'));
        return;
      }
      return origW(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const auth = await desfireAuthAes(drv, 1, 0, keyHex, rndA);
    assert.equal(auth.authenticated, true);
    assert.equal(auth.sessionKey.length, 16);

    await desfireWriteData(drv, 1, '010203', 1, 0, '48454C4C4F');
    const rd = await desfireReadData(drv, 1, '010203', 1, 0, 5);
    assert.equal(rd.ascii, 'HELLO');

    // NTAG 424 DNA SUN PICCData decrypt + AES-CMAC verify
    const uid = parseHex('04112233445566');
    const ctr = new Uint8Array([0x2A, 0x00, 0x00]); // 42
    const piccPlain = concatBytes(new Uint8Array([0xC7]), uid, ctr, new Uint8Array(5));
    const piccEnc = aes128CbcEncrypt(piccPlain, key, new Uint8Array(16));
    const sv2 = new Uint8Array(16);
    sv2.set(concatBytes(new Uint8Array([0x3C, 0xC3, 0x00, 0x01, 0x00, 0x80]), uid, ctr));
    const sesMac = aes128Cmac(key, sv2);
    const fullMac = aes128Cmac(sesMac, new Uint8Array(0));
    const truncMac = new Uint8Array(8);
    for (let i = 0; i < 8; i++) truncMac[i] = fullMac[i * 2 + 1];

    const sunOk = verifyNtag424Sun({
      piccDataHex: fmtHex(piccEnc),
      cmacHex: fmtHex(truncMac),
      sdmEncKeyHex: keyHex,
      sdmMacKeyHex: keyHex,
    });
    assert.equal(sunOk.counter, 42);
    assert.equal(sunOk.uid, '04 11 22 33 44 55 66');
    assert.equal(sunOk.cmacVerified, true);

    const sunBad = verifyNtag424Sun({
      piccDataHex: fmtHex(piccEnc),
      cmacHex: '0000000000000000',
      sdmEncKeyHex: keyHex,
      sdmMacKeyHex: keyHex,
    });
    assert.equal(sunBad.cmacVerified, false);
  });

  it('reads EMV public records, Ultralight EV1 counters/tearing, NTAG I2C sector select, and FeliCa services', async () => {
    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        const brTy = p.payload[2];
        if (brTy === 0x01) {
          const idm = parseHex('0102030405060708');
          t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 18, 0x01]), idm, new Uint8Array(8)));
        } else {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 0x00, 0x44, 0x00, 0x04]), parseHex('11223344')));
        }
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2);
        // EMV SELECT / GPO / READ RECORD
        if (d[0] === 0x00 && d[1] === 0xA4) { t._enqueue(cmd, parseHex('009000')); return; }
        if (d[0] === 0x80 && d[1] === 0xA8) { t._enqueue(cmd, parseHex('009000')); return; }
        if (d[0] === 0x00 && d[1] === 0xB2) {
          // Record 70 with Tag 5A (PAN 4111111111111234) + Tag 5F24 (Expiry 281231)
          const rec = parseHex('70105A0841111111111112345F2403281231');
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), rec, parseHex('9000')));
          return;
        }
        // Ultralight EV1 READ_CNT (0x39), CHECK_TEARING (0x3E), INCR_CNT (0xA5), NTAG I2C SECTOR_SELECT (0xC2)
        if (d[0] === 0x39) { t._enqueue(cmd, new Uint8Array([0x00, 0x05 + d[1], 0x00, 0x00])); return; }
        if (d[0] === 0x3E) { t._enqueue(cmd, new Uint8Array([0x00, 0xBD])); return; }
        if (d[0] === 0xA5) { t._enqueue(cmd, new Uint8Array([0x00])); return; }
        if (d[0] === 0xC2) { t._enqueue(cmd, new Uint8Array([0x00])); return; }
        // FeliCa RequestSystemCode (0x0C) & Check (0x06)
        if (d[1] === 0x0C) {
          const idm = parseHex('0102030405060708');
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 13, 0x0D]), idm, new Uint8Array([0x01, 0x00, 0x03])));
          return;
        }
        if (d[1] === 0x06) {
          const idm = parseHex('0102030405060708');
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 29, 0x07]), idm, new Uint8Array([0x00, 0x00, 0x01]), new Uint8Array(16).fill(0x42)));
          return;
        }
      }
      return origW(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);

    const emv = await readEmvPublicData(drv, 1, 'A0000000031010');
    assert.equal(emv.panMasked, '411111••••••1234');
    assert.equal(emv.expiry, '2028-12');

    const cnts = await mgr.readUltralightEv1Counters();
    assert.equal(cnts.length, 3);
    assert.equal(cnts[0].value, 5);
    assert.equal(cnts[0].validFlag, true);
    const inc = await mgr.incrementUltralightEv1Counter(0, 1);
    assert.equal(inc.index, 0);

    const sec = await mgr.ntagI2cSelectSector(1);
    assert.equal(sec.sector, 1);

    const sys = await mgr.requestFeliCaSystemCodes();
    assert.deepEqual(sys.systemCodes, ['0003']);
    const svc = await mgr.readFeliCaService('090F', 0, 2);
    assert.equal(svc.blocks.length, 2);
  });
});

describe('v1.1.0 Suite 11: Hardware Diagnostic & RF Utility Labs (All 7 Tools)', () => {
  it('tests RF Sniffer, OOK Morse/Data codec, Impedance Radar, CW Dimmer, I2C SRAM, GPIO Rules, and TRNG Harvester', async () => {
    // 1. OOK Morse & 8N1 Bitstream round-trip
    assert.equal(encodeMorse('SOS'), '... --- ...');
    const msg = 'HI';
    const bits = [];
    for (const b of new TextEncoder().encode(msg)) {
      bits.push(1);
      for (let i = 0; i < 8; i++) bits.push((b >> i) & 1);
      bits.push(0, 0);
    }
    assert.equal(decodeOokBitStream(bits).text, 'HI');

    // 2. Hardware-backed tools against MockPN532Transport
    const sram = new Uint8Array(64);
    let trngCall = 0;
    const t = new MockPN532Transport(new MockNTAG215());
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2);
        // NTAG I2C SRAM pages 0xF0..0xFF
        if (d[0] === 0xA2 && d[1] >= 0xF0) {
          sram.set(d.slice(2, 6), (d[1] - 0xF0) * 4);
          t._enqueue(cmd, new Uint8Array([0x00]));
          return;
        }
        if (d[0] === 0x30 && d[1] >= 0xF0) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), sram.slice((d[1] - 0xF0) * 4, (d[1] - 0xF0) * 4 + 16)));
          return;
        }
        // Ultralight C 0x1A RndB hardware TRNG challenge
        if (d[0] === 0x1A) {
          trngCall++;
          const rnd = new Uint8Array(8);
          for (let i = 0; i < 8; i++) rnd[i] = (trngCall * 37 + i * 19) & 0xFF;
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 0xAF]), rnd));
          return;
        }
      }
      return origW(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);

    // Passive RF sniffer
    const rfSample = await sampleExternalRfField(drv);
    assert.equal(typeof rfSample.detected, 'boolean');
    assert.equal(drv.rfFieldOn, false);

    // OOK Morse & Data TX (fast 1ms bit/dot for test)
    const mTx = await transmitOokMorse(drv, 'E', { dotMs: 1 });
    assert.equal(mTx.morse, '.');
    const dTx = await transmitOokData(drv, 'A', { bitMs: 1 });
    assert.equal(dTx.bytes, 1);

    // Inductive Proximity Impedance Radar (16-point Diagnose 0x07 sweep)
    const base = await sweepAntennaImpedance(drv);
    assert.equal(base.matrix.length, 16);
    const sweep = await sweepAntennaImpedance(drv, base.matrix);
    assert.equal(sweep.deltaCount, 0);

    // Wireless Power / LED Dimmer (CIU_CWGsP 0x6318)
    const cw1 = await setCwConductance(drv, 42);
    assert.equal(cw1.level, 42);
    const cwRd = await getCwConductance(drv);
    assert.equal(cwRd.level, 42);

    // Through-Glass NTAG I2C Plus 64B SRAM Bridge
    await writeNtagI2cSram(drv, 'GLASS-TUNNEL', false);
    const sramRd = await readNtagI2cSram(drv);
    assert.equal(sramRd.text, 'GLASS-TUNNEL');

    // Zero-Arduino GPIO Automation Rule
    const gRes = await triggerGpioRule(drv, { pinBit: 2, action: 'high' });
    assert.ok((gRes.p3 & (1 << 2)) !== 0);

    // Certified Smartcard Hardware TRNG Entropy Harvester
    const ent = await harvestCardEntropy(drv, 24);
    assert.equal(ent.bytes.length, 24);
    assert.ok(ent.shannonEntropy > 3.5);
    assert.equal(shannonEntropy(new Uint8Array(16)), 0);
  });

  it('tests RF Coupling Benchmarker, Wallet Shielding Tester, NTAG 213 TT Tamper Loop, and OOK Receiver', async () => {
    const t = new MockPN532Transport(new MockNTAG215());
    const origW = t.write.bind(t);
    let ttByte = 0x00;
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_DATA_EXCHANGE && p.payload[2] === 0xA4) {
        t._enqueue(cmd, new Uint8Array([0x00, 0x00, 0x00, 0x00, 0x00, ttByte]));
        return;
      }
      return origW(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);

    // RF Coupling Benchmarker (sweep 33..48 dB and restore original gain)
    const origGain = t.registers[CIU_RF_CFG];
    const bench = await benchmarkRfCoupling(drv, { trials: 2, sweepGains: true });
    assert.equal(bench.results.length, 4);
    assert.equal(bench.best.successPct, 100);
    assert.equal(t.registers[CIU_RF_CFG], origGain);

    // Wallet Shielding & Multi-Card Clash Tester
    const wUnshielded = await testWalletShielding(drv);
    assert.equal(wUnshielded.totalFound, 1);
    assert.ok(wUnshielded.verdict.includes('UNSHIELDED'));
    t.tag = null;
    const wShielded = await testWalletShielding(drv);
    assert.equal(wShielded.totalFound, 0);
    assert.ok(wShielded.verdict.includes('SHIELDED'));

    // NTAG 213 TT Tag Tamper Loop (0xA4): closed (intact) & open (tampered)
    t.tag = new MockNTAG215();
    const ttIntact = await readTagTamperStatus(drv);
    assert.equal(ttIntact.intact, true);
    ttByte = 0x01;
    const ttBroken = await readTagTamperStatus(drv);
    assert.equal(ttBroken.intact, false);

    // OOK Receiver graceful timeout/abort
    const rx = await receiveOokMessage(drv, { bitMs: 2, maxBits: 11, shouldStop: () => true });
    assert.equal(rx.synced, false);
  });
});

describe('v1.1.0 Suite 12: Extended Protocol & RF Labs (ECP, Stego Vault, Forensics, Transit, Dual-Card, Harmonics)', () => {
  it('hides and decrypts an AES-128 post-0xFE stego vault on NTAG215 without disturbing visible NDEF', async () => {
    const t = new MockPN532Transport(new MockNTAG215());
    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);

    // Write visible decoy URL first
    await mgr.writeNdef([{ kind: 'uri', prefix: 'https://', uri: 'boring-decoy.example' }]);
    // Tuck hidden AES-128 vault strictly AFTER 0xFE terminator
    const wr = await writeStegoVaultToTag(drv, 'Meet at pier 7', 's3cr3t!');
    assert.ok(wr.startPage >= 10);

    // Standard NDEF reader STILL only sees the boring decoy URL!
    const visible = await mgr.readTag();
    assert.equal(visible.records.length, 1);
    assert.equal(visible.records[0].full_uri, 'https://boring-decoy.example');

    // Stego reader extracts and decrypts the hidden vault with right passphrase, rejects wrong passphrase
    const dec = await readStegoVaultFromTag(drv, 's3cr3t!');
    assert.equal(dec.plaintext, 'Meet at pier 7');
    await assert.rejects(() => readStegoVaultFromTag(drv, 'wrong-pass'), /CMAC mismatch/);

    // Pure codec round-trip check
    const blob = packStegoVault('TopSecret', 'pw123');
    assert.equal(unpackStegoVault(blob, 'pw123').plaintext, 'TopSecret');
  });

  it('tests Apple ECP injector, YubiKey/ePassport forensics, FeliCa Suica decoder, Dual-Key unlock, and Harmonic Beacon', async () => {
    // 1. FeliCa Suica/PASMO block decoder: 2026-12-07, Rail(0x01), ¥1500 (0x05DC -> LE DC 05)
    const blk = new Uint8Array(16);
    blk[1] = 0x01; // Rail
    const dateWord = ((26 & 0x7F) << 9) | ((12 & 0x0F) << 5) | (7 & 0x1F);
    blk[4] = (dateWord >> 8) & 0xFF;
    blk[5] = dateWord & 0xFF;
    blk[10] = 0xDC; blk[11] = 0x05; // 1500 Yen LE
    const ride = decodeFeliCaTransitBlock(blk);
    assert.equal(ride.date, '2026-12-07');
    assert.equal(ride.balanceYen, 1500);
    assert.ok(ride.type.includes('Rail'));

    // 2. Mock PN532 serving FIDO2 YubiKey, Dual-Key MaxTg=2, FeliCa transit, and ECP/Beacon
    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        const maxTg = p.payload[1];
        const brTy = p.payload[2];
        if (maxTg === 2) {
          const tg1 = concatBytes(new Uint8Array([0x01, 0x00, 0x44, 0x00, 0x04]), parseHex('11112222'));
          const tg2 = concatBytes(new Uint8Array([0x02, 0x00, 0x44, 0x00, 0x04]), parseHex('33334444'));
          t._enqueue(cmd, concatBytes(new Uint8Array([0x02]), tg1, tg2));
          return;
        }
        if (brTy === 0x01) {
          const idm = parseHex('0102030405060708');
          t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 18, 0x01]), idm, new Uint8Array(8)));
          return;
        }
        t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 0x00, 0x04, 0x20, 0x04]), parseHex('AABBCCDD')));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2);
        // FIDO2 AID A0000006472F0001
        if (d[1] === 0xA4 && fmtHex(d.slice(5, 13)).replace(/\s+/g, '') === 'A0000006472F0001') {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), new TextEncoder().encode('U2F_V2'), parseHex('9000')));
          return;
        }
        // FeliCa Check 0x06
        if (d[1] === 0x06) {
          const idm = parseHex('0102030405060708');
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 29, 0x07]), idm, new Uint8Array([0x00, 0x00, 0x01]), blk));
          return;
        }
        t._enqueue(cmd, parseHex('006A82'));
        return;
      }
      return origW(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);

    const ecp = await sendAppleEcpFrame(drv, 'transit');
    assert.equal(ecp.status, 0);

    const foren = await scanSmartcardAppletsAndForensics(drv);
    assert.ok(foren.classification.includes('Security Key'));
    assert.equal(foren.applets[0].aid, 'A0000006472F0001');

    const transit = await readFeliCaTransitHistory(drv, 2);
    assert.equal(transit.latestBalanceYen, 1500);

    const dualOk = await checkDualLaunchKey(drv, '11112222', '33334444');
    assert.equal(dualOk.unlocked, true);
    const dualNo = await checkDualLaunchKey(drv, '11112222', '99999999');
    assert.equal(dualNo.unlocked, false);

    assert.ok(HARMONIC_FREQUENCIES.some((h) => h.mhz === '94.920'));
    const beacon = await transmitRhythmBeacon(drv, 'chirp', { unitMs: 1, cycles: 1 });
    assert.equal(beacon.pulses, 2);
  });
});

describe('v1.1.0 Suite 13: Integrated Hidden Post-0xFE R/W, v2 Universal Save/Load & Crypto Smartcards', () => {
  it('writes hidden post-0xFE stego vault & raw hidden bytes via writeNdef, detects them on read/import, and round-trips v2 JSON', async () => {
    const t = new MockPN532Transport(new MockNTAG215());
    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);

    // 1. Write decoy URL + hidden AES-128 stego vault in one writeNdef call
    const w1 = await mgr.writeNdef([{ kind: 'uri', prefix: 'https://', uri: 'public.example' }], {
      hiddenMode: 'stego', hiddenText: 'Hidden Cargo 99', hiddenPassphrase: 'vault-key',
    });
    assert.ok(w1.hidden_bytes >= 24);

    // 2. Read back -> visible NDEF is ONLY the decoy URL, AND hidden_data flags hasStegoVault=true & vaultEncrypted=true!
    const rd1 = await mgr.readTag();
    assert.equal(rd1.records[0].full_uri, 'https://public.example');
    assert.ok(rd1.hidden_data && rd1.hidden_data.detected);
    assert.equal(rd1.hidden_data.hasStegoVault, true);
    assert.equal(rd1.hidden_data.vaultEncrypted, true);
    assert.throws(() => unpackStegoVault(parseHex(rd1.hidden_data.rawAfterFeHex), ''), /AES-128 encrypted/);
    const dec = unpackStegoVault(parseHex(rd1.hidden_data.rawAfterFeHex), 'vault-key');
    assert.equal(dec.plaintext, 'Hidden Cargo 99');
    assert.equal(dec.encrypted, true);

    // 3. Raw .bin & Flipper .nfc imports ALSO detect the hidden post-0xFE vault!
    const binImported = importRawBinary(exportRawBinary(rd1), 'stego.bin');
    assert.equal(binImported.hidden_data.hasStegoVault, true);
    const nfcImported = importFlipperNfc(exportFlipperNfc(rd1));
    assert.equal(nfcImported.hidden_data.hasStegoVault, true);

    // 3b. Passwordless (optional-passphrase) post-0xFE vault (0xF533) auto-decodes on Read and rejects tampering
    const plainBlob = packStegoVault('Plain Post-0xFE Vault', '');
    assert.equal(plainBlob[0], 0xF5);
    assert.equal(plainBlob[1], 0x33);
    const plainDec = unpackStegoVault(plainBlob, '');
    assert.equal(plainDec.encrypted, false);
    assert.equal(plainDec.plaintext, 'Plain Post-0xFE Vault');
    const tamperedPlain = new Uint8Array(plainBlob);
    tamperedPlain[4] ^= 0x01;
    assert.throws(() => unpackStegoVault(tamperedPlain, ''), /integrity check failed/);

    await mgr.writeNdef([{ kind: 'text', lang: 'en', text: 'Visible' }], {
      hiddenMode: 'stego', hiddenText: 'No-Password Vault Note', hiddenPassphrase: '',
    });
    const rdPlain = await mgr.readTag();
    assert.equal(rdPlain.hidden_data.hasStegoVault, true);
    assert.equal(rdPlain.hidden_data.vaultEncrypted, false);
    assert.equal(rdPlain.hidden_data.vaultPlaintext, 'No-Password Vault Note');

    // 4. Write raw plain hidden trailing bytes after 0xFE
    await mgr.writeNdef([{ kind: 'text', lang: 'en', text: 'Visible' }], {
      hiddenMode: 'raw', hiddenText: 'SECRET-TAIL',
    });
    const rd2 = await mgr.readTag();
    assert.equal(rd2.records[0].text, 'Visible');
    assert.ok(rd2.hidden_data.trailingAscii.includes('SECRET-TAIL'));

    // 5. v2 JSON lossless round-trip preserves ALL extended fields (hidden_data, security_card, felica, ev1_counters, tamper_status)
    const fullRich = {
      ...rd2,
      signature_verified: true,
      signature_key_name: 'NXP NTAG21x',
      security_card: { fido2: { versions: ['FIDO_2_1'], aaguid: '00112233-4455-6677-8899-aabbccddeeff' } },
      felica: { systemCodes: ['0003'] },
      ev1_counters: [{ index: 0, value: 7, tearing: '0xBD' }],
      tamper_status: { intact: true },
    };
    const json = exportTagJson(fullRich);
    assert.ok(json.includes('field532-tag-dump-v2'));
    const loaded = importTagJson(json);
    assert.equal(loaded.hidden_data.trailingAscii, rd2.hidden_data.trailingAscii);
    assert.equal(loaded.security_card.fido2.aaguid, '00112233-4455-6677-8899-aabbccddeeff');
    assert.equal(loaded.ev1_counters[0].value, 7);
    assert.equal(loaded.tamper_status.intact, true);
    assert.equal(loaded.signature_verified, true);
  });

  it('deep-inspects FIDO2/CTAP2 (AAGUID), OpenPGP (cardholder + fingerprints), PIV (CHUID), and ePassport (PACE)', async () => {
    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    let activeAid = '';
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2);
        if (d[0] === 0x00 && d[1] === 0xA4 && d[2] === 0x04) {
          activeAid = fmtHex(d.slice(5, 5 + d[4])).replace(/\s+/g, '');
          if (activeAid === 'A0000006472F0001') { t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), new TextEncoder().encode('U2F_V2'), parseHex('9000'))); return; }
          if (activeAid === 'D27600012401') { t._enqueue(cmd, parseHex('009000')); return; }
          if (activeAid === 'A000000308') { t._enqueue(cmd, parseHex('00610B500950495620546F6B656E9000')); return; }
          if (activeAid === 'A0000002471001') { t._enqueue(cmd, parseHex('009000')); return; }
          t._enqueue(cmd, parseHex('006A82')); return;
        }
        // FIDO2 CTAP2 GetInfo (80 10 00 00 01 04 00)
        if (d[0] === 0x80 && d[1] === 0x10 && activeAid === 'A0000006472F0001') {
          const fakeCbor = concatBytes(new TextEncoder().encode('FIDO_2_1'), new Uint8Array([0x03, 0x50]), parseHex('0102030405060708090A0B0C0D0E0F10'));
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 0x00]), fakeCbor, parseHex('9000')));
          return;
        }
        // OpenPGP GET DATA 0065 & 006E
        if (d[0] === 0x00 && d[1] === 0xCA && d[3] === 0x65) {
          t._enqueue(cmd, parseHex('00650B5B09526973693C3C4164619000')); // "Risi<<Ada"
          return;
        }
        if (d[0] === 0x00 && d[1] === 0xCA && d[3] === 0x6E) {
          const fp60 = new Uint8Array(60);
          fp60.fill(0xAA, 0, 20); fp60.fill(0xBB, 20, 40); fp60.fill(0xCC, 40, 60);
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 0xC5, 60]), fp60, parseHex('9000')));
          return;
        }
        // PIV CHUID (00 CB 3F FF ...)
        if (d[0] === 0x00 && d[1] === 0xCB) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 0x53, 18, 0x34, 16]), parseHex('11223344556677889900AABBCCDDEEFF'), parseHex('9000')));
          return;
        }
        // ePassport EF.CardAccess SELECT 011C & READ BINARY
        if (d[0] === 0x00 && d[1] === 0xA4 && d[2] === 0x02) { t._enqueue(cmd, parseHex('009000')); return; }
        if (d[0] === 0x00 && d[1] === 0xB0) { t._enqueue(cmd, parseHex('0031063004060201029000')); return; }
      }
      return origW(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const sec = await inspectSecurityCardDeep(drv, 1);
    assert.ok(sec.fido2.versions.includes('FIDO_2_1'));
    assert.equal(sec.fido2.aaguid, '01020304-0506-0708-090a-0b0c0d0e0f10');
    assert.equal(sec.openpgp.cardholder, 'Risi, Ada');
    assert.equal(sec.openpgp.signFp, 'AA'.repeat(20));
    assert.equal(sec.piv.guid, '11223344556677889900AABBCCDDEEFF');
    assert.equal(sec.epassport.paceSupported, true);
  });
});

describe('v1.1.0 Suite 14: Harmonic FM/AM Transmitter & Packet/Morse Receiver', () => {
  it('encodes/decodes CRC-8 framed radio packets, rejects bit-flips, decodes Morse timings, and runs TX/RX', async () => {
    // 1. CRC-8 framed packet round-trip with leading noise bits
    const pkt = buildRadioPacket('HELLO FM');
    assert.equal(pkt.frame[0], 0xAA);
    assert.equal(pkt.frame[1], 0x53);
    const noisyStream = [0, 0, 1, 0, 0, ...pkt.bits, 0, 0];
    const parsed = parseRadioPacketBits(noisyStream);
    assert.equal(parsed.found, true);
    assert.equal(parsed.crcValid, true);
    assert.equal(parsed.text, 'HELLO FM');

    // Flip 1 payload bit -> CRC-8 must detect corruption!
    const badBits = [...pkt.bits];
    badBits[30] ^= 1;
    const parsedBad = parseRadioPacketBits(badBits);
    assert.equal(parsedBad.found, true);
    assert.equal(parsedBad.crcValid, false);

    // 2. Morse timing decoder -> "SOS"
    const sosRuns = [
      { on: true, ms: 80 }, { on: false, ms: 80 }, { on: true, ms: 80 }, { on: false, ms: 80 }, { on: true, ms: 80 },
      { on: false, ms: 240 },
      { on: true, ms: 240 }, { on: false, ms: 80 }, { on: true, ms: 240 }, { on: false, ms: 80 }, { on: true, ms: 240 },
      { on: false, ms: 240 },
      { on: true, ms: 80 }, { on: false, ms: 80 }, { on: true, ms: 80 }, { on: false, ms: 80 }, { on: true, ms: 80 },
    ];
    const mDec = decodeMorseTimings(sosRuns, 80);
    assert.equal(mDec.morse, '... --- ...');
    assert.equal(mDec.text, 'SOS');

    // 3. Hardware TX & RX graceful execution
    const t = new MockPN532Transport(null);
    const drv = new PN532Driver();
    await drv.connect(t);
    const tx = await transmitHarmonicPacket(drv, 'OK', { bitMs: 1 });
    assert.equal(tx.frame.length, 6);
    const rx = await receiveHarmonicData(drv, { mode: 'packet', bitMs: 2, listenMs: 10, shouldStop: () => true });
    assert.equal(rx.mode, 'packet');
  });
});

describe('v1.1.0 Suite 15: Complete Apple ECP 1.0/2.0 Tooling & Peak Contactless Forensics Engine', () => {
  it('builds, decodes, and runs Express Mode ECP 1.0/2.0 wakeup + Type A poll cycles', async () => {
    assert.ok(APPLE_ECP_PRESETS.length >= 10);
    const homekey = buildAppleEcp2Frame({ terminalType: 2, subType: 6, tciHex: '010203' });
    const dec2 = decodeAppleEcpFrame(homekey);
    assert.equal(dec2.valid, true);
    assert.equal(dec2.version, 'ECP 2.0');
    assert.equal(dec2.tci, '010203');
    assert.ok(dec2.summary.includes('HomeKey'));

    const dec1 = decodeAppleEcpFrame('6A 01 00 00 02');
    assert.equal(dec1.valid, true);
    assert.equal(dec1.version, 'ECP 1.0');
    assert.ok(dec1.summary.includes('VAS Only'));

    const bad = decodeAppleEcpFrame('00 01 02');
    assert.equal(bad.valid, false);

    const t = new MockPN532Transport(new MockNTAG215());
    const drv = new PN532Driver();
    await drv.connect(t);
    const cyc = await sendEcpAndPollCycle(drv, homekey);
    assert.equal(cyc.wokeDevice, true);
    assert.ok(cyc.uid.length > 0);
  });

  it('runs Peak Contactless Forensics (timing, rotating UID, Fudan vendor, hidden post-0xFE, Gen1a, report export)', async () => {
    // 1. Test rotating 0x08 random UID smartphone wallet detection + EMV PPSE + Apple HomeKey AID
    let pollIdx = 0;
    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        pollIdx++;
        const uid = new Uint8Array([0x08, 0x11, 0x22, pollIdx]);
        t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 0x00, 0x04, 0x20, 0x04]), uid));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2);
        // PPSE SELECT -> Visa
        if (d[1] === 0xA4 && d[4] === 0x0E) {
          const ppse = parseHex('6F26840E325041592E5359532E4444463031A514BF0C11610F4F07A0000000031010500456495341');
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), ppse, parseHex('9000')));
          return;
        }
        // Apple HomeKey AID
        if (d[1] === 0xA4 && d[4] === 0x0C) {
          t._enqueue(cmd, parseHex('009000'));
          return;
        }
        t._enqueue(cmd, parseHex('006A82'));
        return;
      }
      return origW(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const rep = await runDeepTagForensics(drv);
    assert.equal(rep.rotatingUid, true);
    assert.ok(rep.classification.includes('Smartphone Mobile Wallet'));
    assert.ok(rep.anomalies.some((a) => a.includes('Rotating')));
    assert.ok(rep.applets.some((a) => a.name.includes('HomeKey')));

    const txt = formatForensicsReport(rep);
    assert.ok(txt.includes('Deep Contactless Forensics Report'));
    assert.ok(txt.includes('Smartphone Mobile Wallet'));

    // 2. Test Fudan clone Type 2 with hidden post-0xFE data
    const ntag = new MockNTAG215(parseHex('1D112233445566'));
    const t2 = new MockPN532Transport(ntag);
    const drv2 = new PN532Driver();
    await drv2.connect(t2);
    const mgr2 = new TagManager(drv2);
    await mgr2.writeNdef([{ kind: 'text', lang: 'en', text: 'Decoy' }], { hiddenMode: 'raw', hiddenText: 'HIDDEN-BYTE' });
    const rep2 = await runDeepTagForensics(drv2);
    assert.ok(rep2.manufacturer.includes('Fudan'));
    assert.ok(rep2.anomalies.some((a) => a.includes('Fudan')));
    assert.ok(rep2.anomalies.some((a) => a.includes('Hidden')));
  });
});

describe('v1.1.0 Suite 16: 2-Unit Air-Gapped 13.56 MHz DEP File Transfer, Encrypted Chat & Link Benchmark', () => {
  // Build a virtual 13.56 MHz DEP RF channel pairing two real PN532Driver instances
  function createVirtualTwoUnitLink() {
    const tA = new MockPN532Transport(null);
    const tB = new MockPN532Transport(null);
    let pendingFromA = null;
    let resolveBGet = null;
    let resolveAExch = null;

    const origA = tA.write.bind(tA);
    const origB = tB.write.bind(tB);

    tA.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origA(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_JUMP_FOR_DEP) {
        tA._enqueue(cmd, new Uint8Array([0x00, 0x01])); // Status 0x00, Tg 0x01
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const data = p.payload.slice(2);
        if (resolveBGet) {
          const fn = resolveBGet; resolveBGet = null;
          fn(data);
        } else {
          pendingFromA = data;
        }
        await new Promise((res) => { resolveAExch = res; }).then((reply) => {
          tA._enqueue(cmd, concatBytes(new Uint8Array([0x00]), reply));
        });
        return;
      }
      return origA(bytes);
    };

    tB.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origB(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_TG_INIT_AS_TARGET) {
        tB._enqueue(cmd, new Uint8Array([0x01, 0x00]));
        return;
      }
      if (cmd === CMD_TG_GET_DATA) {
        if (pendingFromA) {
          const d = pendingFromA; pendingFromA = null;
          tB._enqueue(cmd, concatBytes(new Uint8Array([0x00]), d));
        } else {
          new Promise((res) => { resolveBGet = res; }).then((d) => {
            tB._enqueue(cmd, concatBytes(new Uint8Array([0x00]), d));
          });
        }
        return;
      }
      if (cmd === CMD_TG_SET_DATA) {
        const reply = p.payload.slice(1);
        tB._enqueue(cmd, new Uint8Array([0x00]));
        if (resolveAExch) {
          const fn = resolveAExch; resolveAExch = null;
          fn(reply);
        }
        return;
      }
      return origB(bytes);
    };
    return { tA, tB };
  }

  it('transfers multi-chunk plain & AES-128 encrypted files between two PN532 drivers with CRC-32 verification', async () => {
    assert.equal(crc32Hex(new TextEncoder().encode('123456789')), 'CBF43926');
    const enc = encryptLinkPayload(new TextEncoder().encode('SecretFile'), 'pw');
    assert.equal(new TextDecoder().decode(decryptLinkPayload(enc, 'pw')), 'SecretFile');
    assert.throws(() => decryptLinkPayload(enc, 'wrong'), /CMAC/);

    // 1. Plain 750-byte multi-chunk file transfer
    const { tA, tB } = createVirtualTwoUnitLink();
    const drvA = new PN532Driver();
    const drvB = new PN532Driver();
    await drvA.connect(tA);
    await drvB.connect(tB);

    const sample = new Uint8Array(750);
    for (let i = 0; i < sample.length; i++) sample[i] = (i * 17 + 3) & 0xFF;

    const [txRes, rxRes] = await Promise.all([
      sendFileOverDep(drvA, { filename: 'keys.bin', mime: 'application/octet-stream', bytes: sample, baudCode: 2 }),
      receiveFileOverDep(drvB),
    ]);
    assert.equal(txRes.chunks, 4);
    assert.equal(rxRes.filename, 'keys.bin');
    assert.equal(rxRes.crcValid, true);
    assert.ok(equalBytes(rxRes.bytes, sample));

    // 2. AES-128 Encrypted file transfer
    const secretBytes = new TextEncoder().encode('TOP-SECRET-AIRGAPPED-PAYLOAD-'.repeat(20));
    const [txEnc, rxEnc] = await Promise.all([
      sendFileOverDep(drvA, { filename: 'secret.txt', mime: 'text/plain', bytes: secretBytes, passphrase: 'my-shared-key' }),
      receiveFileOverDep(drvB, { passphrase: 'my-shared-key' }),
    ]);
    assert.equal(txEnc.encrypted, true);
    assert.equal(rxEnc.encrypted, true);
    assert.ok(equalBytes(rxEnc.bytes, secretBytes));
  });

  it('runs air-gapped AES-128 encrypted chat and 2-unit RF PING/PONG link benchmark', async () => {
    const { tA, tB } = createVirtualTwoUnitLink();
    const drvA = new PN532Driver();
    const drvB = new PN532Driver();
    await drvA.connect(tA);
    await drvB.connect(tB);

    // Encrypted Chat
    const [chatTx, chatRx] = await Promise.all([
      sendChatOverDep(drvA, 'Hello from air-gapped laptop A!', { passphrase: 'chat-key' }),
      receiveChatOverDep(drvB, { passphrase: 'chat-key', replyText: 'Copy that from B!' }),
    ]);
    assert.equal(chatRx.text, 'Hello from air-gapped laptop A!');
    assert.equal(chatTx.replyText, 'Copy that from B!');

    // 2-Unit RF Link Benchmark (5 PING/PONG round-trips)
    const [bench, resp] = await Promise.all([
      benchmarkTwoUnitLink(drvA, { count: 5, baudCode: 2 }),
      respondTwoUnitPing(drvB, { count: 5 }),
    ]);
    assert.equal(bench.ok, 5);
    assert.equal(bench.lossPct, 0);
    assert.equal(resp.echoed, 5);

    // Dual-Unit Contactless Docking / Alignment Ping Sensor
    const [dockRes, beaconRes] = await Promise.all([
      dockingPingStep(drvA, { baudCode: 2, seq: 1 }),
      runDockingBeaconTarget(drvB, { maxPings: 1 }),
    ]);
    assert.equal(dockRes.docked, true);
    assert.ok(dockRes.qualityPct >= 25);
    assert.equal(beaconRes.count, 1);
  });

  it('packs and unpacks F532BNDL multi-file SHA-256 bundles and rejects single-byte tampering', () => {
    const f1 = { filename: 'evidence.json', mime: 'application/json', bytes: new TextEncoder().encode('{"case":"A-101","ok":true}') };
    const f2 = { filename: 'keys.bin', mime: 'application/octet-stream', bytes: new Uint8Array([0xFF, 0xA0, 0xD3, 0xF7, 0x01, 0x02]) };
    const packed = packFileBundle([f1, f2]);
    assert.equal(new TextDecoder().decode(packed.bytes.slice(0, 8)), 'F532BNDL');

    const unpacked = unpackFileBundle(packed.bytes);
    assert.ok(unpacked && unpacked.isBundle);
    assert.equal(unpacked.files.length, 2);
    assert.equal(unpacked.files[0].filename, 'evidence.json');
    assert.equal(unpacked.files[0].shaValid, true);
    assert.ok(equalBytes(unpacked.files[0].bytes, f1.bytes));
    assert.equal(unpacked.files[1].filename, 'keys.bin');
    assert.equal(unpacked.files[1].shaValid, true);
    assert.ok(equalBytes(unpacked.files[1].bytes, f2.bytes));

    // Flip 1 byte in the last file payload and verify SHA-256 detects tampering
    const tampered = new Uint8Array(packed.bytes);
    tampered[tampered.length - 1] ^= 0x01;
    assert.throws(() => unpackFileBundle(tampered), /SHA-256 mismatch/);

    // Verify SAS formatting
    const sas = formatShortAuthString(new Uint8Array(32).fill(0x5A));
    assert.equal(sas.words.split('-').length, 6);
    assert.match(sas.digits, /^\d{3}-\d{3}$/);
    assert.ok(sas.display.includes(sas.digits));
  });

  it('negotiates Ephemeral ECDH P-256 with matching 6-word SAS and transfers a multi-file SHA-256 bundle over DEP', async () => {
    const { tA, tB } = createVirtualTwoUnitLink();
    const drvA = new PN532Driver();
    const drvB = new PN532Driver();
    await drvA.connect(tA);
    await drvB.connect(tB);

    const packedBundle = packFileBundle([
      { filename: 'report.txt', mime: 'text/plain', bytes: new TextEncoder().encode('Air-gapped field report line 1\nLine 2\n') },
      { filename: 'dump.bin', mime: 'application/octet-stream', bytes: new Uint8Array(240).map((_, i) => (i * 7) & 0xFF) },
    ]);

    let txSasSeen = null;
    let rxSasSeen = null;
    const [txRes, rxRes] = await Promise.all([
      sendFileOverDep(drvA, {
        filename: packedBundle.filename,
        mime: packedBundle.mime,
        bytes: packedBundle.bytes,
        useEcdh: true,
        baudCode: 2,
        onSas: (s) => { txSasSeen = s; },
      }),
      receiveFileOverDep(drvB, {
        useEcdh: true,
        onSas: (s) => { rxSasSeen = s; },
      }),
    ]);

    assert.equal(txRes.ecdh, true);
    assert.equal(rxRes.ecdh, true);
    assert.equal(txRes.encrypted, true);
    assert.equal(rxRes.encrypted, true);
    assert.ok(txSasSeen && rxSasSeen);
    assert.equal(txSasSeen.display, rxSasSeen.display);
    assert.equal(txRes.sas.display, rxRes.sas.display);
    assert.equal(rxRes.crcValid, true);
    assert.ok(rxRes.bundleFiles && rxRes.bundleFiles.length === 2);
    assert.equal(rxRes.bundleFiles[0].filename, 'report.txt');
    assert.equal(rxRes.bundleFiles[0].shaValid, true);
    assert.equal(rxRes.bundleFiles[1].filename, 'dump.bin');
    assert.equal(rxRes.bundleFiles[1].shaValid, true);
    assert.equal(rxRes.bundleFiles[1].size, 240);
  });
});

describe('v1.1.0 Suite 17: MIFARE Classic HALT Re-Select, MAD1/Block 0 Analysis, CIU Restore & Polling Timeout', () => {
  it('re-selects card on failed MIFARE Classic Auth (real HALT silicon) and decodes Block 0, MAD1, and Access Bits', async () => {
    const uid = parseHex('7A7B7B2A');
    const blocks = Array.from({ length: 64 }, () => new Uint8Array(16));
    // Exact real-card layout: Sector 00 MAD1 (A0A1A2A3A4A5), Sector 02 (A0A1A2A3A4A5), Sectors 03/04/14/15 (FFFFFFFFFFFF), others locked
    blocks[0] = parseHex('7A7B7B2A500804006263646566676869'); // Fudan "bcdefghi" + valid BCC 0x50
    blocks[1] = parseHex('6F015190519000000000000000000000'); // MAD1 CRC-8 0x6F, Info 0x01, AIDs 51 90 on S01/S02
    blocks[3] = parseHex('000000000000787788C1000000000000'); // Key B hidden, GPB 0xC1
    blocks[11] = parseHex('00000000000078778805000000000000');
    for (const s of [3, 4, 14, 15]) {
      blocks[s * 4 + 3] = parseHex('000000000000FF078069FFFFFFFFFFFF');
    }
    const secKeyA = {
      0: 'A0A1A2A3A4A5', 2: 'A0A1A2A3A4A5',
      3: 'FFFFFFFFFFFF', 4: 'FFFFFFFFFFFF', 14: 'FFFFFFFFFFFF', 15: 'FFFFFFFFFFFF',
    };

    const t = new MockPN532Transport(null);
    let halted = false;
    let authedSec = -1;
    let reselectCount = 0;
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === 0x4A) { // InListPassiveTarget
        halted = false;
        authedSec = -1;
        reselectCount++;
        t._enqueue(cmd, new Uint8Array([0x01, 0x01, 0x00, 0x04, 0x08, 0x04, ...uid]));
        return;
      }
      if (cmd === 0x40) { // InDataExchange
        if (halted) {
          t._enqueue(cmd, new Uint8Array([0x14])); // Real silicon stays HALTed until re-select!
          return;
        }
        const mCmd = p.payload[2];
        const blk = p.payload[3];
        if (mCmd === 0x60 || mCmd === 0x61) {
          const sec = Math.floor(blk / 4);
          const keyHex = fmtHex(p.payload.slice(4, 10)).replace(/\s+/g, '');
          if (mCmd === 0x60 && secKeyA[sec] === keyHex) {
            authedSec = sec;
            t._enqueue(cmd, new Uint8Array([0x00]));
          } else {
            halted = true; // Failed auth puts real card into HALT!
            authedSec = -1;
            t._enqueue(cmd, new Uint8Array([0x14]));
          }
          return;
        }
        if (mCmd === 0x30) {
          if (Math.floor(blk / 4) !== authedSec) {
            halted = true;
            t._enqueue(cmd, new Uint8Array([0x14]));
          } else {
            t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), blocks[blk]));
          }
          return;
        }
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);
    const tag = await mgr.readTag({ timeoutMs: 1000 });

    assert.ok(reselectCount > 10, 'Expected card re-selection after failed auth attempts');
    assert.equal(tag.family, 'mifare_classic');
    assert.ok(tag.mifare);
    assert.equal(tag.mifare.unlocked_sectors, 6);
    assert.equal(tag.mifare.locked_sectors, 10);
    assert.equal(tag.mifare.factory_default_sectors, 4);
    assert.equal(tag.writable, true);
    assert.equal(tag.locked, false);

    // Block 0 silicon & BCC checks
    assert.equal(tag.mifare.block0.bccValid, true);
    assert.equal(tag.mifare.block0.bccHex, '0x50');
    assert.ok(tag.mifare.block0.siliconHint.includes('Fudan'));
    assert.equal(tag.mifare.block0.manufAscii, 'bcdefghi');

    // MAD1 checks
    assert.ok(tag.mifare.mad);
    assert.equal(tag.mifare.mad.version, 1);
    assert.equal(tag.mifare.mad.crcValid, true);
    assert.equal(tag.mifare.mad.storedCrcHex, '0x6F');
    assert.equal(tag.mifare.mad.publisherSector, 1);
    assert.equal(tag.mifare.mad.entries.length, 2);
    assert.equal(tag.mifare.mad.entries[0].aidHex, '51 90');

    // Trailer Key B hidden vs readable checks
    assert.equal(tag.sectors[0].key_b_hidden, true);
    assert.equal(tag.sectors[3].key_b_hidden, false);
    assert.equal(tag.sectors[3].key_b, 'FFFFFFFFFFFF');

    // Memory Explorer MAD1, GPB & Block 0 silicon docs
    const madCrcDoc = describeMifareClassicByte(tag, 0, 1, 0);
    assert.ok(madCrcDoc.byteDesc.includes('VALID'));
    const gpbDoc = describeMifareClassicByte(tag, 0, 3, 9);
    assert.ok(gpbDoc.bits.some((r) => r.name === 'DA' && r.active));
    const manufDoc = describeMifareClassicByte(tag, 0, 0, 8);
    assert.ok(manufDoc.byteDesc.includes('Fudan'));

    // Flipper .nfc partial export (?? for locked blocks, Key A preserved in unlocked trailers) + re-import + MIFARE diffTags
    const nfcText = exportFlipperNfc(tag);
    assert.ok(nfcText.includes('Block 4: ?? ?? ?? ??'));
    assert.ok(nfcText.includes('Block 3: A0 A1 A2 A3 A4 A5 78 77 88 C1'));
    const reimp = importFlipperNfc(nfcText);
    assert.equal(reimp.mifare.unlocked_sectors, 6);
    assert.equal(reimp.mifare.mad.crcValid, true);

    // MIFARE Classic block diffing
    const modTag = JSON.parse(JSON.stringify(tag));
    modTag.sectors[3].blocks[0].hex = '11 22 33 44 00 00 00 00 00 00 00 00 00 00 00 00';
    const d = diffTags(tag, modTag);
    assert.equal(d.pageDiffs.length, 1);
    assert.equal(d.pageDiffs[0].label, 'Blk 12');
  });

  it('restores CIU registers and cycles RF field when unlockGen1aMagic fails on a non-Gen1a card', async () => {
    const t = new MockPN532Transport(null);
    const rfStates = [];
    const regWrites = [];
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === 0x06) { // ReadRegister -> orig Tx=0x80, Rx=0x80, Bf=0x00
        t._enqueue(cmd, new Uint8Array([0x80, 0x80, 0x00]));
        return;
      }
      if (cmd === 0x08) { // WriteRegister
        const pairs = [];
        for (let i = 1; i + 2 < p.payload.length; i += 3) {
          pairs.push([(p.payload[i] << 8) | p.payload[i + 1], p.payload[i + 2]]);
        }
        regWrites.push(pairs);
        t._enqueue(cmd, new Uint8Array(0));
        return;
      }
      if (cmd === 0x32 && p.payload[1] === 0x01) { // RFConfiguration RF field
        rfStates.push(p.payload[2]);
        t._enqueue(cmd, new Uint8Array(0));
        return;
      }
      if (cmd === 0x42) { // InCommunicateThru -> card does not ACK 0x40
        t._enqueue(cmd, new Uint8Array([0x01]));
        return;
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const res = await unlockGen1aMagic(drv);
    assert.equal(res.unlocked, false);
    const lastWrite = regWrites[regWrites.length - 1];
    assert.deepEqual(lastWrite, [[0x6302, 0x80], [0x6303, 0x80], [0x633D, 0x00]]);
    assert.ok(rfStates.includes(0x00) && rfStates[rfStates.length - 1] === 0x01, 'Expected RF off -> on cycle after HLTA');
  });

  it('polls across multiple sweeps in pollForTarget until a delayed card tap arrives', async () => {
    const t = new MockPN532Transport(null);
    let isoAPolls = 0;
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === 0x4A) {
        if (p.payload[2] === 0x00) isoAPolls++;
        if (p.payload[2] === 0x00 && isoAPolls >= 3) {
          t._enqueue(cmd, new Uint8Array([0x01, 0x01, 0x00, 0x44, 0x00, 0x07, 0x04, 1, 2, 3, 4, 5, 6]));
        } else {
          t._enqueue(cmd, new Uint8Array([0x00]));
        }
        return;
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);
    const found = await mgr.pollForTarget(3000, { multiProtocol: false });
    assert.equal(found.length, 1);
    assert.equal(isoAPolls, 3);
  });

  it('ships offline Tier 1-3 public key lists, runs cancellable scanMifareKeys with HALT recovery, and restores retries on stop', async () => {
    const t1 = getBuiltInMifareKeyList('tier1_official');
    const t2 = getBuiltInMifareKeyList('tier2_factory');
    const t3 = getBuiltInMifareKeyList('tier3_legacy');
    const all = getBuiltInMifareKeyList('all_public');
    const t4 = getBuiltInMifareKeyList('tier4_merged');
    assert.equal(t1.length, 3);
    assert.equal(t2.length, 18);
    assert.equal(t3.length, 12);
    assert.equal(all.length, 33);
    assert.ok(t4.length >= 2511, `Expected >=2511 Tier 4 keys, got ${t4.length}`);
    assert.equal(t4[0], 'FFFFFFFFFFFF');
    assert.equal(t4[1], 'A0A1A2A3A4A5');
    assert.equal(t4[2], 'D3F7D3F7D3F7');
    assert.equal(new Set(t4).size, t4.length, 'Tier 4 keys must be deduplicated');
    assert.ok(t4.every((k) => /^[0-9A-F]{12}$/.test(k)));
    assert.ok(all.every((k) => /^[0-9A-F]{12}$/.test(k)));
    assert.ok(OTHER_CHIP_FACTORY_DEFAULTS.length >= 5);
    assert.deepEqual(parseKeyDictionary(formatKeyListAsDic(all, 'Test Export')), all);

    // Real-HALT virtual card where Sector 1 uses Tier 3 key 714C5C886E97 (Key B) and Sector 5 uses 4D3A99C351DD (Key A)
    const uid = parseHex('7A7B7B2A');
    const t = new MockPN532Transport(null);
    let halted = false;
    const retryWrites = [];
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === 0x32 && p.payload[1] === 0x05) {
        retryWrites.push(p.payload[4]);
        t._enqueue(cmd, new Uint8Array(0));
        return;
      }
      if (cmd === 0x4A) {
        halted = false;
        t._enqueue(cmd, new Uint8Array([0x01, 0x01, 0x00, 0x04, 0x08, 0x04, ...uid]));
        return;
      }
      if (cmd === 0x40) {
        if (halted) { t._enqueue(cmd, new Uint8Array([0x14])); return; }
        const mCmd = p.payload[2];
        const blk = p.payload[3];
        const sec = Math.floor(blk / 4);
        const kHex = fmtHex(p.payload.slice(4, 10)).replace(/\s+/g, '');
        if ((sec === 1 && mCmd === 0x61 && kHex === '714C5C886E97') || (sec === 5 && mCmd === 0x60 && kHex === '4D3A99C351DD')) {
          t._enqueue(cmd, new Uint8Array([0x00]));
        } else {
          halted = true;
          t._enqueue(cmd, new Uint8Array([0x14]));
        }
        return;
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    retryWrites.length = 0;
    const mgr = new TagManager(drv);

    const progressEvents = [];
    const res = await mgr.scanMifareKeys({
      keys: t3,
      sectors: [1, 5, 6],
      tryKeyA: true,
      tryKeyB: true,
      stopAtFirstKeyPerSector: true,
      onProgress: (p) => progressEvents.push(p),
    });

    assert.equal(res.aborted, false);
    assert.equal(res.found.length, 2);
    assert.deepEqual(res.found.map((f) => `${f.sector}:${f.keyType}:${f.keyHex}`), [
      '1:B:714C5C886E97',
      '5:A:4D3A99C351DD',
    ]);
    assert.equal(progressEvents[progressEvents.length - 1].pct, 100);
    assert.equal(retryWrites[0], 0x04);
    assert.equal(retryWrites[retryWrites.length - 1], 0x20);

    // Test mid-scan abort + clean retry restoration
    let calls = 0;
    const abortedRes = await mgr.scanMifareKeys({
      keys: all,
      sectors: [6, 7, 8],
      shouldStop: () => ++calls > 4,
    });
    assert.equal(abortedRes.aborted, true);
    assert.equal(retryWrites[retryWrites.length - 1], 0x20);
  });
});

describe('v1.3.0 Suite 18: Reader Honeypot, Forensics/PCAP/Fleet/Air-Gap, Smartcard Posture & AN10922 KDF', () => {
  it('classifies reader APDUs, runs ReaderHoneypot scripted/fallback interrogation, and detects UID-only readers', async () => {
    const cSeos = classifyIncomingApdu(parseHex('00A4040008A00000044000010100'));
    assert.equal(cSeos.category, 'Access Control');
    assert.ok(cSeos.targetLabel.includes('SEOS'));

    const cDf = classifyIncomingApdu(parseHex('905A0000033042F500'));
    assert.equal(cDf.category, 'DESFire');
    assert.ok(cDf.targetLabel.includes('3042F5'));

    const rules = parseResponderRules('# test\n00A4040008A000000440000101 -> 9000\n* -> 6A82');
    assert.equal(rules.length, 2);

    // Simulate a wall reader sending SEOS SELECT then DESFire GetVersion, followed by a UID-only reader session
    const t = new MockPN532Transport(null);
    let sessionStep = 0;
    let apduIdx = 0;
    const readerApdus = [
      parseHex('00A4040008A00000044000010100'),
      parseHex('9060000000'),
    ];
    const replies = [];
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === 0x8C) { // TgInitAsTarget
        sessionStep++;
        apduIdx = 0;
        if (sessionStep <= 2) t._enqueue(cmd, new Uint8Array([0x08, 0xE0, 0x80]));
        else t._enqueue(cmd, new Uint8Array([0x29])); // stop
        return;
      }
      if (cmd === 0x86) { // TgGetData
        if (sessionStep === 1 && apduIdx < readerApdus.length) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), readerApdus[apduIdx++]));
        } else {
          t._enqueue(cmd, new Uint8Array([0x29])); // released
        }
        return;
      }
      if (cmd === 0x8E) { // TgSetData
        replies.push(fmtHex(p.payload.slice(1)));
        t._enqueue(cmd, new Uint8Array([0x00]));
        return;
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const hp = new ReaderHoneypot(drv);
    const origTWrite = t.write;
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origTWrite(bytes); }
      if (p.payload[0] === 0x8C && sessionStep >= 2) {
        hp._stopRequested = true;
        t._enqueue(0x8C, new Uint8Array([0x08]));
        return;
      }
      return origTWrite(bytes);
    };
    await hp.start({ mode: 'scripted', rulesText: '00A4040008A000000440000101 -> 9000\n9060 -> 040101129100\n* -> 6A82' });
    await hp._loopPromise;
    await hp.stop();

    assert.ok(hp.sessions.length >= 2);
    assert.deepEqual(replies, ['90 00', '04 01 01 12 91 00']);
    const sum = summarizeReaderPosture(hp.sessions);
    assert.equal(sum.totalApdus, 2);
    assert.ok(sum.uidOnlySessions >= 1);
    const repTxt = formatHoneypotReport(hp.sessions);
    assert.ok(repTxt.includes('HID iCLASS SEOS'));
    assert.ok(repTxt.includes('DESFire GetVersion'));
  });

  it('passes FIPS 180-4 SHA-256 & RFC 4231 HMAC-SHA256, builds Wireshark .pcap, seals/verifies bundles & audits badge fleet', async () => {
    // Official FIPS 180-4 SHA-256('abc')
    assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    // Official RFC 4231 Test Case 2: HMAC-SHA256("Jefe", "what do ya want for nothing?")
    const mac = fmtHex(hmacSha256('Jefe', 'what do ya want for nothing?')).replace(/\s+/g, '').toLowerCase();
    assert.equal(mac, '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');

    // Wireshark .pcap binary verification
    const pcap = buildPcapFromLogs([
      { id: 1, ts: '12:34:56.789', category: 'pn532', txHex: 'D4 02', rxHex: 'D5 03 32 01 06 07' },
    ]);
    const dv = new DataView(pcap.buffer, pcap.byteOffset, pcap.byteLength);
    assert.equal(dv.getUint32(0, true), 0xA1B2C3D4); // libpcap magic
    assert.equal(dv.getUint16(4, true), 2);          // major v2
    assert.equal(dv.getUint16(6, true), 4);          // minor v4
    assert.equal(dv.getUint32(20, true), 147);       // DLT_USER0
    assert.ok(pcap.length > 24 + 32);

    // SHA-256 Sealed Evidence Bundle + tamper detection
    const bundle = buildSealedEvidenceBundle({
      caseId: 'CASE-LAB-99',
      analyst: 'Adam',
      notes: 'Air-gapped audit',
      fleetTags: [{ label: 'Card 1', tag: { uid: '7A 7B 7B 2A', chip: 'MIFARE Classic 1K' } }],
    });
    const okCheck = verifySealedEvidenceBundle(JSON.stringify(bundle));
    assert.equal(okCheck.valid, true);
    assert.equal(okCheck.caseId, 'CASE-LAB-99');

    // Mutate a single character -> must fail verification!
    const tampered = JSON.parse(JSON.stringify(bundle));
    tampered.payload.case_meta.notes = 'Air-gapped audit!';
    const badCheck = verifySealedEvidenceBundle(tampered);
    assert.equal(badCheck.valid, false);

    // Badge Fleet Comparative Auditor
    const fleet = analyzeBadgeFleet([
      { tag: { uid: '7A 7B 7B 2A', chip: 'MIFARE Classic 1K', mifare: { factory_default_sectors: 4, block0: { siliconHint: 'Fudan' }, keys_found: [{ key: 'A0A1A2A3A4A5', type: 'A' }] } } },
      { tag: { uid: '7A 7B 7B 2A', chip: 'MIFARE Classic 1K', mifare: { factory_default_sectors: 0, block0: { siliconHint: 'NXP' }, keys_found: [{ key: 'A0A1A2A3A4A5', type: 'A' }] } } },
    ]);
    assert.equal(fleet.duplicateUids.length, 1);
    assert.equal(fleet.sharedKeys.length, 1);
    assert.ok(fleet.findings.some((f) => f.includes('DUPLICATE UID')));
    assert.ok(fleet.findings.some((f) => f.includes('SHARED STATIC KEYS')));
    assert.ok(fleet.findings.some((f) => f.includes('MIXED SILICON')));

    const ag = await runAirGapAudit();
    assert.equal(ag.zeroExternal, true);
  });

  it('passes official NXP AN10922 AES-128 KDF vector, decodes DESFire posture, FIDO2 CBOR, PIV X.509, PACE OIDs, SEOS & Calypso', async () => {
    // Official NXP AN10922 Section 2.2.1 AES-128 Key Diversification Test Vector
    const divKey = deriveAn10922Aes128Key(
      parseHex('00112233445566778899AABBCCDDEEFF'),
      parseHex('04782E21801D803042F54E585020416275'),
    );
    assert.equal(fmtHex(divKey).replace(/\s+/g, ''), 'A8DD63A3B89D54B37CA802473FDA9175');

    const kdfOut = deriveDiversifiedMifareKey({
      method: 'an10922',
      masterKeyHex: '00112233445566778899AABBCCDDEEFF',
      uidHex: '04782E21801D80',
      aidHex: '3042F5',
      systemIdHex: '4E585020416275',
    });
    assert.equal(kdfOut.key16Hex, 'A8DD63A3B89D54B37CA802473FDA9175');
    assert.equal(kdfOut.mifare6Hex, 'A8DD63A3B89D');

    // DESFire KeySettings decoder
    const ksAes = decodeDesfireKeySettings(0x0B, 0x85);
    assert.equal(ksAes.keyType, 'AES-128');
    assert.equal(ksAes.maxKeys, 5);
    assert.equal(ksAes.allowChangeMasterKey, true);
    assert.equal(ksAes.freeDirectoryList, true);
    assert.equal(ksAes.freeCreateDelete, false);

    // Pure-JS CBOR decoder + FIDO2 AAGUID lookup (YubiKey 5 NFC: 2fc0579f-8113-47ea-b116-bb5a8db9202a)
    const cborSample = concatBytes(
      new Uint8Array([0xA4]), // map(4)
      new Uint8Array([0x01, 0x81, 0x68]), new TextEncoder().encode('FIDO_2_1'), // 1: ["FIDO_2_1"]
      new Uint8Array([0x03, 0x50]), parseHex('2FC0579F811347EAB116BB5A8DB9202A'), // 3: aaguid
      new Uint8Array([0x04, 0xA2, 0x62]), new TextEncoder().encode('rk'), new Uint8Array([0xF5, 0x62]), new TextEncoder().encode('uv'), new Uint8Array([0xF4]), // 4: {rk:true, uv:false}
      new Uint8Array([0x0E, 0x19, 0x05, 0x04]), // 14: 0x0504
    );
    const decodedCbor = decodeCbor(cborSample);
    assert.deepEqual(decodedCbor['1'], ['FIDO_2_1']);
    assert.equal(decodedCbor['4'].rk, true);
    assert.equal(decodedCbor['4'].uv, false);
    assert.equal(decodedCbor['14'], 0x0504);

    // Pure-JS X.509 DER parser (minimal valid v3 cert with Subject CN=Field532, Issuer CN=LabCA, ECDSA P-256)
    const derTag = (t, body) => concatBytes(
      new Uint8Array(body.length >= 128 ? [t, 0x81, body.length] : [t, body.length]),
      body,
    );
    const encStr = (s) => new TextEncoder().encode(s);
    const cnOid = derTag(0x06, new Uint8Array([0x55, 0x04, 0x03]));
    const makeName = (cn) => derTag(0x30, derTag(0x31, derTag(0x30, concatBytes(cnOid, derTag(0x0C, encStr(cn))))));
    const validity = derTag(0x30, concatBytes(derTag(0x17, encStr('250101000000Z')), derTag(0x17, encStr('301231235959Z'))));
    const ecOid = derTag(0x06, parseHex('2A8648CE3D0201'));
    const p256Oid = derTag(0x06, parseHex('2A8648CE3D030107'));
    const spki = derTag(0x30, concatBytes(derTag(0x30, concatBytes(ecOid, p256Oid)), derTag(0x03, new Uint8Array([0x00, 0x04, 0xAA]))));
    const tbs = derTag(0x30, concatBytes(
      derTag(0xA0, derTag(0x02, new Uint8Array([0x02]))), // v3
      derTag(0x02, new Uint8Array([0x01, 0x02, 0x03])),   // serial
      derTag(0x30, ecOid),                                // sigAlg
      makeName('LabCA'),                                  // issuer
      validity,                                           // validity
      makeName('Field532'),                               // subject
      spki,                                               // spki
    ));
    const fakeCert = derTag(0x30, concatBytes(tbs, derTag(0x30, ecOid), derTag(0x03, new Uint8Array([0x00, 0x00]))));
    const parsedCert = parseX509CertificateDer(fakeCert);
    assert.ok(parsedCert);
    assert.equal(parsedCert.subject, 'CN=Field532');
    assert.equal(parsedCert.issuer, 'CN=LabCA');
    assert.equal(parsedCert.notBefore, '2025-01-01');
    assert.equal(parsedCert.notAfter, '2030-12-31');
    assert.equal(parsedCert.keyAlgo, 'ECDSA / P-256');
    assert.equal(parsedCert.sha256Thumbprint.length, 64);

    // ePassport EF.CardAccess PACE OID decoder (0.4.0.127.0.7.2.2.4.2.2 = id-PACE-ECDH-GM-AES-CBC-CMAC-128)
    const paceEf = derTag(0x31, derTag(0x30, derTag(0x06, parseHex('04007F00070202040202'))));
    const paceList = decodePaceCardAccess(paceEf);
    assert.equal(paceList.length, 1);
    assert.equal(paceList[0].name, 'id-PACE-ECDH-GM-AES-CBC-CMAC-128');

    // Mock ISO 14443-4 card responding to FIDO2 CBOR, HID SEOS, and Calypso SFI 07
    const t2 = new MockPN532Transport(null);
    const origW2 = t2.write.bind(t2);
    t2.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW2(bytes); }
      if (p.payload[0] === 0x40) {
        const apduHex = fmtHex(p.payload.slice(2)).replace(/\s+/g, '');
        if (apduHex.includes('A0000006472F0001')) {
          t2._enqueue(0x40, concatBytes(new Uint8Array([0x00]), encStr('U2F_V2'), new Uint8Array([0x90, 0x00])));
          return;
        }
        if (apduHex === '80100000010400') {
          t2._enqueue(0x40, concatBytes(new Uint8Array([0x00, 0x00]), cborSample, new Uint8Array([0x90, 0x00])));
          return;
        }
        if (apduHex.includes('A000000440000101')) {
          t2._enqueue(0x40, concatBytes(new Uint8Array([0x00, 0x6F, 0x02, 0xAA, 0xBB, 0x90, 0x00])));
          return;
        }
        if (apduHex.includes('315449432E494341')) {
          t2._enqueue(0x40, new Uint8Array([0x00, 0x90, 0x00]));
          return;
        }
        if (apduHex === '00B2013C00') {
          t2._enqueue(0x40, new Uint8Array([0x00, 0x11, 0x22, 0x33, 0x44, 0x90, 0x00]));
          return;
        }
        t2._enqueue(0x40, new Uint8Array([0x00, 0x6A, 0x82]));
        return;
      }
      return origW2(bytes);
    };
    const drv2 = new PN532Driver();
    await drv2.connect(t2);
    const fido = await inspectFido2Card(drv2, 1);
    assert.equal(fido.hardwareModel, 'Yubico YubiKey 5 NFC / 5C NFC');
    assert.equal(fido.options.rk, true);
    const seos = await inspectSeosCard(drv2, 1);
    assert.ok(seos && seos.present);
    const cal = await inspectCalypsoCard(drv2, 1);
    assert.ok(cal && cal.environmentHex === '11 22 33 44');
  });

  it('deep coverage: DESFire posture/GetValue, PIV 61xx GET RESPONSE X.509, ePassport PACE, Honeypot reject/permissive modes & HMAC KDF', async () => {
    // 1. Honeypot audit_reject & audit_permissive reply logic + edge classifications
    const cFile = classifyIncomingApdu(parseHex('00A4000C02E103'));
    assert.equal(cFile.insName, 'SELECT FILE');
    assert.ok(cFile.targetLabel.includes('E103'));
    const cCustom = classifyIncomingApdu(parseHex('00A40400064649454C4435'));
    assert.ok(cCustom.targetLabel.includes('FIELD5'));
    assert.equal(classifyIncomingApdu(new Uint8Array(0)).insName, 'EMPTY');

    const dummyHp = new ReaderHoneypot(new PN532Driver());
    dummyHp.mode = 'audit_reject';
    assert.equal(fmtHex(dummyHp._selectReply(parseHex('00A4040007D2760000850101')).reply), '6A 82');
    assert.equal(fmtHex(dummyHp._selectReply(parseHex('905A00000301020300')).reply), '91 A0');
    dummyHp.mode = 'audit_permissive';
    assert.equal(fmtHex(dummyHp._selectReply(parseHex('00A4040007D2760000850101')).reply), '90 00');
    assert.equal(fmtHex(dummyHp._selectReply(parseHex('905A00000301020300')).reply), '91 00');
    dummyHp.sessions.push({ id: 1, apdus: [] });
    dummyHp.clear();
    assert.equal(dummyHp.sessions.length, 0);

    // 2. HMAC-SHA256 KDF sector separation & sealed bundle format guard & clean fleet audit
    const h1 = deriveDiversifiedMifareKey({ method: 'hmac_sha256', masterKeyHex: '00112233445566778899AABBCCDDEEFF', uidHex: '7A7B7B2A', sector: 1 });
    const h2 = deriveDiversifiedMifareKey({ method: 'hmac_sha256', masterKeyHex: '00112233445566778899AABBCCDDEEFF', uidHex: '7A7B7B2A', sector: 2 });
    assert.equal(h1.mifare6Hex.length, 12);
    assert.notEqual(h1.mifare6Hex, h2.mifare6Hex);
    assert.throws(() => verifySealedEvidenceBundle('{"format":"wrong"}'), /Not a valid Field532 sealed evidence bundle/);

    const cleanFleet = analyzeBadgeFleet([
      { tag: { uid: '01 02 03 04', chip: 'MIFARE Classic 1K', hidden_data: { detected: true }, desfire: { applications: [{ aid: 'F53201' }] }, mifare: { factory_default_sectors: 0, block0: { siliconHint: 'NXP' }, keys_found: [{ key: '111111111111', type: 'A' }] } } },
      { tag: { uid: '05 06 07 08', chip: 'MIFARE Classic 1K', signature_verified: true, mifare: { factory_default_sectors: 0, block0: { siliconHint: 'NXP' }, keys_found: [{ key: '222222222222', type: 'A' }] } } },
    ]);
    assert.equal(cleanFleet.duplicateUids.length, 0);
    assert.equal(cleanFleet.cardsWithHiddenData, 1);
    assert.equal(cleanFleet.desfireAids.length, 1);
    assert.ok(cleanFleet.findings.some((f) => f.includes('COVERT DATA')));
    assert.ok(cleanFleet.findings.some((f) => f.includes('UID-diversified')));

    // 3. End-to-end DESFire GetKeySettings (0x45), GetKeyVersion (0x64), postureFindings, and GetValue (0x6C)
    const tDf = new MockPN532Transport(null);
    let dfStep = 0;
    let curAid = '000000';
    const origDf = tDf.write.bind(tDf);
    tDf.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origDf(bytes); }
      if (p.payload[0] === 0x40) {
        const ins = p.payload[3];
        if (ins === 0x60) { dfStep = 1; tDf._enqueue(0x40, concatBytes(new Uint8Array([0x00, 0x04, 0x01, 0x01, 0x12, 0x00, 0x1A, 0x05]), new Uint8Array([0x91, 0xAF]))); return; }
        if (ins === 0xAF && dfStep === 1) { dfStep = 2; tDf._enqueue(0x40, concatBytes(new Uint8Array([0x00, 0x04, 0x01, 0x01, 0x02, 0x00, 0x1A, 0x05]), new Uint8Array([0x91, 0xAF]))); return; }
        if (ins === 0xAF && dfStep === 2) { dfStep = 0; tDf._enqueue(0x40, concatBytes(new Uint8Array([0x00]), parseHex('04112233445566AABBCCDDEE1226'), new Uint8Array([0x91, 0x00]))); return; }
        if (ins === 0x6E) { tDf._enqueue(0x40, new Uint8Array([0x00, 0x00, 0x10, 0x00, 0x91, 0x00])); return; }
        if (ins === 0x5A) { curAid = fmtHex(p.payload.slice(7, 10)).replace(/\s+/g, ''); tDf._enqueue(0x40, new Uint8Array([0x00, 0x91, 0x00])); return; }
        if (ins === 0x45) {
          // PICC: Legacy DES (0x01), freeDir + freeCreateDelete (0x0F); App: AES-128 (0x83), settings 0x0F
          tDf._enqueue(0x40, curAid === '000000' ? new Uint8Array([0x00, 0x0F, 0x01, 0x91, 0x00]) : new Uint8Array([0x00, 0x0F, 0x83, 0x91, 0x00]));
          return;
        }
        if (ins === 0x64) { tDf._enqueue(0x40, new Uint8Array([0x00, curAid === '000000' ? 0x00 : 0x02, 0x91, 0x00])); return; }
        if (ins === 0x6A) { tDf._enqueue(0x40, new Uint8Array([0x00, 0xF5, 0x32, 0x01, 0x91, 0x00])); return; }
        if (ins === 0x6F) { tDf._enqueue(0x40, new Uint8Array([0x00, 0x02, 0x91, 0x00])); return; }
        if (ins === 0xF5) { tDf._enqueue(0x40, new Uint8Array([0x00, 0x02, 0x00, 0xEE, 0xEE, 0x91, 0x00])); return; }
        if (ins === 0x6C) { tDf._enqueue(0x40, new Uint8Array([0x00, 0x2A, 0x00, 0x00, 0x00, 0x91, 0x00])); return; } // Value = 42
        tDf._enqueue(0x40, new Uint8Array([0x00, 0x91, 0x9D]));
        return;
      }
      return origDf(bytes);
    };
    const drvDf = new PN532Driver();
    await drvDf.connect(tDf);
    const dfInfo = await inspectDesfire(drvDf, 1);
    assert.ok(dfInfo.piccKeySettings);
    assert.equal(dfInfo.piccKeySettings.keyType, 'Legacy DES / 2K3DES');
    assert.equal(dfInfo.piccKey0Version, '0x00');
    assert.ok(dfInfo.postureFindings.some((f) => f.includes('legacy DES')));
    assert.ok(dfInfo.postureFindings.some((f) => f.includes('unauthenticated application Create/Delete')));
    assert.equal(dfInfo.applications[0].keySettings.keyType, 'AES-128');
    assert.equal(dfInfo.applications[0].key0Version, '0x02');
    const valRes = await desfireGetValue(drvDf, 1, 'F53201', 2);
    assert.equal(valRes.value, 42);

    // 4. End-to-end PIV 61xx GET RESPONSE chaining for 5FC105 X.509 cert + ePassport PACE OIDs
    const derTag2 = (t, body) => concatBytes(new Uint8Array(body.length >= 128 ? [t, 0x81, body.length] : [t, body.length]), body);
    const enc2 = (s) => new TextEncoder().encode(s);
    const cnOid2 = derTag2(0x06, new Uint8Array([0x55, 0x04, 0x03]));
    const mkNm = (cn) => derTag2(0x30, derTag2(0x31, derTag2(0x30, concatBytes(cnOid2, derTag2(0x0C, enc2(cn))))));
    const val2 = derTag2(0x30, concatBytes(derTag2(0x17, enc2('260101000000Z')), derTag2(0x17, enc2('291231235959Z'))));
    const rsaOid = derTag2(0x06, parseHex('2A864886F70D010101'));
    const spki2 = derTag2(0x30, concatBytes(derTag2(0x30, rsaOid), derTag2(0x03, new Uint8Array([0x00, 0x30, 0x00]))));
    const tbs2 = derTag2(0x30, concatBytes(derTag2(0xA0, derTag2(0x02, new Uint8Array([0x02]))), derTag2(0x02, new Uint8Array([0x09])), derTag2(0x30, rsaOid), mkNm('GovCA'), val2, mkNm('Alice'), spki2));
    const certDer = derTag2(0x30, concatBytes(tbs2, derTag2(0x30, rsaOid), derTag2(0x03, new Uint8Array([0x00, 0x00]))));
    const pivCertTlv = derTag2(0x53, concatBytes(derTag2(0x70, certDer), derTag2(0x71, new Uint8Array([0x00]))));
    const splitAt = Math.floor(pivCertTlv.length / 2);
    const chunk1 = pivCertTlv.slice(0, splitAt);
    const chunk2 = pivCertTlv.slice(splitAt);
    const paceEf2 = derTag2(0x31, derTag2(0x30, derTag2(0x06, parseHex('04007F00070202040202'))));

    const tPiv = new MockPN532Transport(null);
    const origPiv = tPiv.write.bind(tPiv);
    tPiv.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origPiv(bytes); }
      if (p.payload[0] === 0x40) {
        const hex = fmtHex(p.payload.slice(2)).replace(/\s+/g, '');
        if (hex.includes('A000000308')) { tPiv._enqueue(0x40, new Uint8Array([0x00, 0x90, 0x00])); return; }
        if (hex === '00CB3FFF055C035FC10500') {
          tPiv._enqueue(0x40, concatBytes(new Uint8Array([0x00]), chunk1, new Uint8Array([0x61, chunk2.length])));
          return;
        }
        if (hex.startsWith('00C00000')) {
          tPiv._enqueue(0x40, concatBytes(new Uint8Array([0x00]), chunk2, new Uint8Array([0x90, 0x00])));
          return;
        }
        if (hex.includes('A0000002471001')) { tPiv._enqueue(0x40, new Uint8Array([0x00, 0x90, 0x00])); return; }
        if (hex === '00A4020C02011C') { tPiv._enqueue(0x40, new Uint8Array([0x00, 0x90, 0x00])); return; }
        if (hex === '00B0000040') { tPiv._enqueue(0x40, concatBytes(new Uint8Array([0x00]), paceEf2, new Uint8Array([0x90, 0x00]))); return; }
        tPiv._enqueue(0x40, new Uint8Array([0x00, 0x6A, 0x82]));
        return;
      }
      return origPiv(bytes);
    };
    const drvPiv = new PN532Driver();
    await drvPiv.connect(tPiv);
    const pivInfo = await inspectPivCard(drvPiv, 1);
    assert.ok(pivInfo && pivInfo.cert);
    assert.equal(pivInfo.cert.subject, 'CN=Alice');
    assert.equal(pivInfo.cert.issuer, 'CN=GovCA');
    assert.equal(pivInfo.cert.keyAlgo, 'RSA');
    const epInfo = await inspectEPassportCard(drvPiv, 1);
    assert.equal(epInfo.paceSupported, true);
    assert.equal(epInfo.paceProtocols[0].name, 'id-PACE-ECDH-GM-AES-CBC-CMAC-128');
  });
});

describe('v1.3.0 Suite 19: Protocol Sequencer, NDEF Boundary Vectors, RF Profiling & Smartcard Crypto (BAC, MIFARE Plus, DESFire 3DES, NTAG 424 SDM)', () => {
  it('executes multi-step APDU/PN532 sequences with assertions and generates all 7 NDEF boundary vectors', async () => {
    assert.ok(SEQUENCER_PRESETS.length >= 5);
    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      if (p.payload[0] === 0x4A) {
        t._enqueue(0x4A, new Uint8Array([0x01, 0x01, 0x00, 0x04, 0x20, 0x04, 0xDE, 0xAD, 0xBE, 0xEF]));
        return;
      }
      if (p.payload[0] === 0x40) {
        t._enqueue(0x40, new Uint8Array([0x00, 0x6F, 0x02, 0xAA, 0xBB, 0x90, 0x00]));
        return;
      }
      return origW(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);

    const script = `
      # Test variables + assertions
      PN532 02
      ASSERT RX LEN>=4
      SELECT
      APDU 00A4040004$UID
      ASSERT SW==9000
      ASSERT SW!=6A82
      ASSERT RX CONTAINS AABB
      SLEEP 5
    `;
    const parsed = parseSequencerScript(script);
    assert.equal(parsed.length, 8);
    const res = await runProtocolSequence(drv, script);
    assert.equal(res.allPassed, true);
    assert.equal(res.passed, 8);
    assert.equal(res.vars.UID, 'DEADBEEF');

    // All 7 NDEF/TLV boundary vectors
    for (const v of NDEF_BOUNDARY_VECTORS) {
      const built = buildNdefBoundaryVector(v.id);
      assert.ok(built.ndefBytes.length >= 3);
      assert.ok(built.tlvBytes.length > built.ndefBytes.length);
    }
    const v256 = buildNdefBoundaryVector('tlv_3byte_256');
    assert.equal(v256.tlvBytes[0], 0x03);
    assert.equal(v256.tlvBytes[1], 0xFF); // 3-byte TLV length marker!
    const vChunk = buildNdefBoundaryVector('chunked_3part');
    const recs = decodeRecords(vChunk.ndefBytes);
    assert.equal(recs.length, 1);
    assert.equal(recs[0].text, 'Part1-Part2-Part3');
  });

  it('profiles RTT timing (native/HCE/relay), runs 2D RF Shmoo Plot with CIU restore, and logs perimeter anomalies', async () => {
    const sLow = computeTimingStats([4, 5, 4.5, 5.2, 4.8, 5.1]);
    assert.equal(sLow.risk, 'low');
    const sMed = computeTimingStats([8, 25, 10, 42, 12, 39]);
    assert.equal(sMed.risk, 'medium');
    const sHigh = computeTimingStats([52, 55, 58, 54, 60, 51]);
    assert.equal(sHigh.risk, 'high');

    // Mock PN532 where card only activates when CW >= 18 and RX Gain >= 0x40 (33 dB)
    const t = new MockPN532Transport(null);
    let curCw = 0x3F;
    let curGain = 0x48;
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === 0x06) {
        const out = [];
        for (let i = 1; i + 1 < p.payload.length; i += 2) {
          const addr = (p.payload[i] << 8) | p.payload[i + 1];
          out.push(addr === 0x6318 ? curCw : addr === 0x6316 ? curGain : addr === 0x6307 ? 0x01 : 0x00);
        }
        t._enqueue(cmd, new Uint8Array(out));
        return;
      }
      if (cmd === 0x08) {
        for (let i = 1; i + 2 < p.payload.length; i += 3) {
          const addr = (p.payload[i] << 8) | p.payload[i + 1];
          const val = p.payload[i + 2];
          if (addr === 0x6318) curCw = val;
          if (addr === 0x6316) curGain = val;
        }
        t._enqueue(cmd, new Uint8Array(0));
        return;
      }
      if (cmd === 0x4A) {
        if (curCw >= 18 && (curGain & 0x70) >= 0x40) {
          t._enqueue(cmd, new Uint8Array([0x01, 0x01, 0x00, 0x44, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04]));
        } else {
          t._enqueue(cmd, new Uint8Array([0x00]));
        }
        return;
      }
      return origW(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const prof = await runTimingProfiler(drv, { samples: 6, probeMode: 'poll' });
    assert.equal(prof.stats.count, 6);
    assert.equal(prof.rotatingUid, false);

    const shmoo = await runRfShmooPlot(drv, {
      cwLevels: [8, 18, 52],
      gainLevels: [{ code: 0x00, db: 18 }, { code: 0x40, db: 33 }, { code: 0x70, db: 48 }],
    });
    assert.equal(shmoo.minWorkingCw, 18);
    assert.equal(shmoo.minWorkingDb, 33);
    assert.equal(shmoo.passCells, 4); // (18,33),(18,48),(52,33),(52,48)
    assert.equal(curCw, 0x3F, 'CIU_CWGsP must be restored after Shmoo sweep');
    assert.equal(curGain, 0x48, 'CIU_RFCfg must be restored after Shmoo sweep');

    const perim = await samplePerimeterStatus(drv, { pollCard: true });
    assert.equal(perim.externalField, true);
    assert.equal(perim.cardUid, '01 02 03 04');
    const csv = exportPerimeterEvents([{ ...perim, type: 'EXTERNAL_RF_DETECTED', detail: 'Test' }], 'csv');
    const jsonl = exportPerimeterEvents([{ ...perim, type: 'EXTERNAL_RF_DETECTED', detail: 'Test' }], 'jsonl');
    assert.ok(csv.includes('EXTERNAL_RF_DETECTED'));
    assert.equal(JSON.parse(jsonl.trim()).type, 'EXTERNAL_RF_DETECTED');
  });

  it('passes FIPS 180-4 SHA-1 & ICAO 9303 Appendix D.1 BAC vector, runs BAC auth, MIFARE Plus SL audit, DESFire 3DES/DES & NTAG 424 SDM 0x5F', async () => {
    // 1. Official FIPS 180-4 SHA-1('abc')
    assert.equal(sha1Hex('abc'), 'a9993e364706816aba3e25717850c26c9cd0d89d');

    // 2. Official ICAO Doc 9303 Part 11 Appendix D.1 Worked Example
    assert.equal(computeMrzCheckDigit('L898902C<'), 3);
    assert.equal(computeMrzCheckDigit('690806'), 1);
    assert.equal(computeMrzCheckDigit('940623'), 6);
    const bac = deriveBacKeysFromMrz({ docNumber: 'L898902C<', dob: '690806', expiry: '940623' });
    assert.equal(bac.mrzInfo, 'L898902C<369080619406236');
    assert.equal(bac.kEncHex, 'AB94FDECF2674FDFB9B391F85D7F76F2');
    assert.equal(bac.kMacHex, '7962D9ECE03D1ACD4C76089DCE131543');

    // 3. End-to-end ePassport BAC Mutual Auth + MIFARE Plus SL3/SL1 + DESFire 3DES (0x1A) & Legacy DES (0x0A) + NTAG 424 SDM (0x5F)
    const rndIc = parseHex('4608F91988702212');
    const rndIfd = parseHex('781723860C06C226');
    const kIfd = parseHex('0B795240CB7049B01C19B33E32804F0B');
    const kIc = parseHex('0B4F80323EB3191CB04970CB4052790B');

    const des3Key = parseHex('00112233445566778899AABBCCDDEEFF');
    const rndB8 = parseHex('0102030405060708');
    const rndA8 = parseHex('1122334455667788');
    let dfAuthMode = 0;
    let sdmLastPayload = null;

    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      if (p.payload[0] === 0x40) {
        const apdu = p.payload.slice(2);
        const hex = fmtHex(apdu).replace(/\s+/g, '');
        // ePassport SELECT / GET CHALLENGE / EXTERNAL AUTHENTICATE
        if (hex.includes('A0000002471001')) { t._enqueue(0x40, new Uint8Array([0x00, 0x90, 0x00])); return; }
        if (hex === '0084000008') { t._enqueue(0x40, concatBytes(new Uint8Array([0x00]), rndIc, new Uint8Array([0x90, 0x00]))); return; }
        if (hex.startsWith('0082000028')) {
          const eIfd = apdu.slice(5, 37);
          const mIfd = apdu.slice(37, 45);
          assert.equal(fmtHex(mIfd), fmtHex(desRetailMac(eIfd, bac.kMac)));
          const rPlain = concatBytes(rndIc, rndIfd, kIc);
          const eIc = des3CbcEncrypt(rPlain, bac.kEnc, new Uint8Array(8));
          const mIc = desRetailMac(eIc, bac.kMac);
          t._enqueue(0x40, concatBytes(new Uint8Array([0x00]), eIc, mIc, new Uint8Array([0x90, 0x00])));
          return;
        }
        // MIFARE Plus SL3 FirstAuth (0x70 0x00 0x40 0x00)
        if (hex === '70004000') {
          t._enqueue(0x40, concatBytes(new Uint8Array([0x00, 0x90]), new Uint8Array(16).fill(0x5A)));
          return;
        }
        // DESFire 0x1A (3DES) & 0x0A (DES) Auth
        if (apdu[0] === 0x90 && (apdu[1] === 0x1A || apdu[1] === 0x0A)) {
          dfAuthMode = apdu[1];
          const encB = des3CbcEncrypt(rndB8, des3Key, new Uint8Array(8));
          t._enqueue(0x40, concatBytes(new Uint8Array([0x00]), encB, new Uint8Array([0x91, 0xAF])));
          return;
        }
        if (apdu[0] === 0x90 && apdu[1] === 0xAF) {
          const token = apdu.slice(5, 21);
          const rndAPrime = concatBytes(rndA8.slice(1), rndA8.slice(0, 1));
          const ivOut = dfAuthMode === 0x0A ? new Uint8Array(8) : token.slice(8, 16);
          const encAPrime = des3CbcEncrypt(rndAPrime, des3Key, ivOut);
          t._enqueue(0x40, concatBytes(new Uint8Array([0x00]), encAPrime, new Uint8Array([0x91, 0x00])));
          return;
        }
        // NTAG 424 DNA ChangeFileSettings (0x5F)
        if (apdu[0] === 0x90 && apdu[1] === 0x5F) {
          sdmLastPayload = apdu.slice(5, 5 + apdu[4]);
          t._enqueue(0x40, new Uint8Array([0x00, 0x91, 0x00]));
          return;
        }
      }
      return origW(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);

    const bacRes = await authenticateEPassportBac(drv, 1, {
      docNumber: 'L898902C<', dob: '690806', expiry: '940623',
      rndIfdOverride: rndIfd, kIfdOverride: kIfd,
    });
    assert.equal(bacRes.authenticated, true);
    assert.equal(bacRes.ksEncHex.length, 32);

    const mfpSl3 = await inspectMifarePlusLevel(drv, 1, 0x20);
    assert.equal(mfpSl3.securityLevel, 'SL3');
    assert.equal(mfpSl3.aesEnforced, true);

    const df3 = await desfireAuthLegacyDes3(drv, 1, { keyNo: 0, keyHex: '00112233445566778899AABBCCDDEEFF', mode: '3des', rndAOverride: rndA8 });
    assert.equal(df3.authenticated, true);
    const df1 = await desfireAuthLegacyDes3(drv, 1, { keyNo: 0, keyHex: '00112233445566778899AABBCCDDEEFF', mode: 'des', rndAOverride: rndA8 });
    assert.equal(df1.authenticated, true);

    const sdmBuilt = buildNtag424SdmSettings({ piccDataOffset: 32, sdmMacInputOffset: 64, sdmMacOffset: 64 });
    assert.equal(sdmBuilt.payload[0], 0x02);
    assert.equal(sdmBuilt.payload[1], 0x40); // SDM enabled bit
    const sdmWr = await configureNtag424Sdm(drv, 1, { piccDataOffset: 32, sdmMacInputOffset: 64, sdmMacOffset: 64 });
    assert.equal(sdmWr.ok, true);
    assert.ok(sdmLastPayload && sdmLastPayload.length === sdmBuilt.payload.length);
  });
});

describe('v1.3.1 Suite 20: Hardware Safety, Lockout Guards & Protocol Interop', () => {
  it('enforces version 1.3.9, Block 0 safety guards, trailer preset 110 label, access-bit validation & NTAG 424 freeze guard', async () => {
    assert.equal(FIELD532_VERSION, '1.3.9');
    const p110 = TRAILER_ACCESS_PRESETS.find((p) => p.id === '110');
    assert.ok(p110 && p110.label.includes('PERMANENTLY FROZEN'));

    // Block 0 guards against bricking Gen2 CUID cards
    assert.throws(() => buildBlock0('88112233', '08', '0400'), /0x88/);
    assert.throws(() => buildBlock0('11223344', '04', '0400'), /Cascade/);
    assert.throws(() => buildBlock0('11223344', '08', '0000'), /00 00/);

    // NTAG 424 DNA SDM Change=0xF freeze guard & offset guard
    assert.throws(() => buildNtag424SdmSettings({ accessHex: 'EFFE' }), /permanently freezes/);
    assert.throws(() => buildNtag424SdmSettings({ sdmMacInputOffset: 80, sdmMacOffset: 40 }), /SDMMACOffset/);

    // writeMifareBlock & writeGen1aBlock reject invalid access-bit complement nibbles
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(new MockNTAG215()));
    const mgr = new TagManager(drv);
    await assert.rejects(() => mgr.writeMifareBlock(3, 'FFFFFFFFFFFF00000000FFFFFFFFFFFF', { allowTrailer: true }), /invalid MIFARE access bits/);
    await assert.rejects(() => writeGen1aBlock(drv, 7, 'FFFFFFFFFFFF00000000FFFFFFFFFFFF'), /invalid MIFARE access bits/);

    // setPassword rejects AUTH0 < 4 (including blank string) and AUTHLIM > 7
    await assert.rejects(() => mgr.setPassword('11223344', 'AABB', { auth0: 0 }), /AUTH0/);
    await assert.rejects(() => mgr.setPassword('11223344', 'AABB', { auth0: '' }), /AUTH0/);
    await assert.rejects(() => mgr.setPassword('11223344', 'AABB', { auth0: 4, authLimit: 8 }), /AUTHLIM/);
  });

  it('writes Ultralight C 3DES key in NXP reversed-half page order and verifies before AUTH0, plus guards Stego Vault unknown CC', async () => {
    const writtenPages = new Map();
    const newKeyHex = '000102030405060708090A0B0C0D0E0F';
    let curKey = parseHex(ULTRALIGHT_C_DEFAULT_KEY);
    let rndB = parseHex('1122334455667788');
    let encRndB = new Uint8Array(8);
    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 0x00, 0x44, 0x00, 0x07]), parseHex('04112233445566')));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2);
        if (d[0] === 0x1A) {
          encRndB = des3CbcEncrypt(rndB, curKey, new Uint8Array(8));
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 0xAF]), encRndB));
          return;
        }
        if (d[0] === 0xAF) {
          const dec = des3CbcDecrypt(d.slice(1, 17), curKey, encRndB);
          const rndA = dec.slice(0, 8);
          const rndAP = concatBytes(rndA.slice(1), rndA.slice(0, 1));
          const reply = des3CbcEncrypt(rndAP, curKey, d.slice(9, 17));
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00, 0x00]), reply));
          return;
        }
        if (d[0] === 0xA2) {
          writtenPages.set(d[1], d.slice(2, 6));
          if (writtenPages.has(44) && writtenPages.has(45) && writtenPages.has(46) && writtenPages.has(47)) {
            // Reconstruct card's internal 3DES key from NXP reversed-half page layout
            const p44 = writtenPages.get(44), p45 = writtenPages.get(45), p46 = writtenPages.get(46), p47 = writtenPages.get(47);
            curKey = new Uint8Array([
              p45[3], p45[2], p45[1], p45[0], p44[3], p44[2], p44[1], p44[0],
              p47[3], p47[2], p47[1], p47[0], p46[3], p46[2], p46[1], p46[0],
            ]);
          }
          t._enqueue(cmd, new Uint8Array([0x00]));
          return;
        }
        if (d[0] === 0x30 && d[1] === 0x00) {
          // Return unrecognized CC (00 00 00 00) to test Stego Vault guard
          t._enqueue(cmd, new Uint8Array(17));
          return;
        }
      }
      return origW(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);

    const res = await mgr.setUltralightCKey(newKeyHex, { auth0: 4, auth1: 0 });
    assert.equal(res.verified, true);
    assert.equal(fmtHex(writtenPages.get(44)), '07 06 05 04');
    assert.equal(fmtHex(writtenPages.get(45)), '03 02 01 00');
    assert.equal(fmtHex(writtenPages.get(46)), '0F 0E 0D 0C');
    assert.equal(fmtHex(writtenPages.get(47)), '0B 0A 09 08');

    // Stego Vault refuses unrecognized CC instead of guessing NTAG215
    await assert.rejects(() => writeStegoVaultToTag(drv, 'secret', ''), /Unrecognized Type 2 Capability Container/);
  });

  it('verifies Sealed Bundles with undefined fields, Flipper v3/v4 NTAG/Ultralight interop, setSerialBaudRate hook & ReaderHoneypot initRxHex', async () => {
    // 1. Sealed Evidence Bundle canonicalJson handles undefined properties cleanly
    const bundle = buildSealedEvidenceBundle({
      caseId: 'CASE-UNDEF',
      analyst: 'Test',
      fleetTags: [{ label: 'Card', tag: { uid: '01020304', extra: undefined }, arr: [1, undefined, 2] }],
    });
    const verified = verifySealedEvidenceBundle(JSON.stringify(bundle));
    assert.equal(verified.valid, true);

    // 2. Flipper v3/v4 NTAG/Ultralight export & import preserves chip type and proper page regions (not all user)
    const tag = new MockNTAG215();
    const drv = new PN532Driver();
    const t = new MockPN532Transport(tag);
    let baudSwitchedTo = null;
    t.setBaudRate = async (b) => { baudSwitchedTo = b; };
    await drv.connect(t);
    const mgr = new TagManager(drv);
    await mgr.writeNdef([{ kind: 'text', lang: 'en', text: 'FlipperV4' }]);
    const rd = await mgr.readTag();
    const nfcTxt = exportFlipperNfc(rd);
    assert.ok(nfcTxt.includes('Device type: NTAG/Ultralight'));
    assert.ok(nfcTxt.includes('NTAG/Ultralight type: NTAG215'));
    const imp = importFlipperNfc(nfcTxt);
    assert.equal(imp.chip, 'NTAG215');
    assert.equal(imp.pages.filter((p) => p.region === 'user').length, 126); // Pages 4..129 only, NOT lock/CFG/PWD

    // 3. setSerialBaudRate calls transport.setBaudRate atomically
    await drv.setSerialBaudRate(460800);
    assert.equal(baudSwitchedTo, 460800);

    // 4. MIFARE Classic Mini (320B) binary import
    const miniBuf = new Uint8Array(320);
    miniBuf.set(parseHex('11223344'), 0);
    miniBuf[4] = 0x11 ^ 0x22 ^ 0x33 ^ 0x44;
    miniBuf[5] = 0x09;
    const miniImp = importRawBinary(miniBuf, 'mini.mfd');
    assert.equal(miniImp.chip, 'MIFARE Classic Mini');
    assert.equal(miniImp.sectors.length, 5);
  });
});

describe('Suite 21: Asymmetric Keypair, Signing, Encrypted Card & field532:crypto NDEF Lab', () => {
  it('round-trips field532:crypto mixed with URI/Text NDEF records on NTAG215 and auto-recognizes SSH/PEM/JWK keys', async () => {
    const kp = await import('../js/keypair_lab.js');

    // 1. Generate Ed25519 & P-256 keypairs and verify auto-recognition of SSH + PEM formats
    const ed = await kp.generateKeypair('ed25519', 'adam@field532');
    assert.equal(ed.publicBytes.length, 32);
    assert.equal(ed.privateBytes.length, 32);
    assert.ok(ed.publicText.startsWith('ssh-ed25519 '));

    const parsedEdPub = await kp.parseAnyKey(ed.publicText);
    assert.equal(parsedEdPub.role, 'public');
    assert.equal(parsedEdPub.alg, 'ed25519');
    assert.equal(parsedEdPub.keyIdHex, ed.keyIdHex);
    assert.equal(parsedEdPub.label, 'adam@field532');

    const parsedEdPriv = await kp.parseAnyKey(ed.privateText);
    assert.equal(parsedEdPriv.role, 'private');
    assert.equal(parsedEdPriv.alg, 'ed25519');
    assert.equal(parsedEdPriv.keyIdHex, ed.keyIdHex);

    const p256 = await kp.generateKeypair('p256', 'p256@host');
    const parsedP256Pub = await kp.parseAnyKey(p256.publicText);
    assert.equal(parsedP256Pub.alg, 'p256');
    assert.equal(parsedP256Pub.keyIdHex, p256.keyIdHex);

    // 2. Mix field532:crypto Public Key record with standard URI + Text records on the SAME NTAG215 tag!
    const pubRec = kp.buildPublicKeyCardRecord({ alg: 'ed25519', publicBytes: ed.publicBytes, label: 'adam@field532' });
    const tag = new MockNTAG215();
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(tag));
    const mgr = new TagManager(drv);

    await mgr.writeNdef([
      { kind: 'uri', prefix: 'https://', uri: 'field532.local' },
      pubRec,
      { kind: 'text', lang: 'en', text: 'Badge #42' },
    ]);
    const rd = await mgr.readTag();
    assert.equal(rd.records.length, 3);
    assert.equal(rd.records[0].kind, 'uri');
    assert.equal(rd.records[1].kind, 'f532_crypto');
    assert.equal(rd.records[1].type_str, 'field532:crypto');
    assert.equal(rd.records[1].card_type, 'public_key');
    assert.equal(rd.records[1].alg, 'ed25519');
    assert.equal(rd.records[1].key_id, ed.keyIdHex);
    assert.equal(rd.records[2].kind, 'text');
    assert.equal(rd.records[2].text, 'Badge #42');
  });

  it('enforces Private Key card password protection and verifies keypair match, Signed, Key-Sealed (Priv->Pub), and Encrypted (Pub->Priv) flows', async () => {
    const kp = await import('../js/keypair_lab.js');

    const ed = await kp.generateKeypair('ed25519', 'primary');
    const edOther = await kp.generateKeypair('ed25519', 'other');
    const p256 = await kp.generateKeypair('p256', 'ec-pair');

    // 1. Password-protected Private Key card round-trip through NDEF
    const privRec = await kp.buildPrivateKeyCardRecord({
      alg: 'ed25519', publicBytes: ed.publicBytes, privateBytes: ed.privateBytes,
      label: 'primary', password: 'card-secret-password',
    });
    const ndefPriv = encodeRecords([privRec]);
    const decPriv = decodeRecords(ndefPriv)[0];
    assert.equal(decPriv.kind, 'f532_crypto');
    assert.equal(decPriv.password_protected, true);

    await assert.rejects(() => kp.unlockPrivateKeyCardRecord(decPriv.f532_crypto, ''), (e) => e.code === 'PASSWORD_REQUIRED');
    await assert.rejects(() => kp.unlockPrivateKeyCardRecord(decPriv.f532_crypto, 'wrong-pwd'), (e) => e.code === 'INVALID_PASSWORD');
    const unlocked = await kp.unlockPrivateKeyCardRecord(decPriv.f532_crypto, 'card-secret-password');
    assert.equal(unlocked.keyIdHex, ed.keyIdHex);

    // 2. Cryptographic Keypair Match (Ed25519)
    const pubCard = decodeRecords(encodeRecords([kp.buildPublicKeyCardRecord({ alg: 'ed25519', publicBytes: ed.publicBytes })]))[0];
    const pubObj = kp.parsePublicKeyCardRecord(pubCard.f532_crypto);
    const matchOk = await kp.verifyKeypairMatch(unlocked, pubObj);
    assert.equal(matchOk.matched, true);

    const wrongPubObj = { role: 'public', alg: 'ed25519', algLabel: 'Ed25519', publicBytes: edOther.publicBytes, keyIdHex: edOther.keyIdHex };
    const matchNo = await kp.verifyKeypairMatch(unlocked, wrongPubObj);
    assert.equal(matchNo.matched, false);

    // 3. Signed Data Card (Private signs -> Public verifies)
    const sigRec = await kp.buildSignedDataCardRecord({
      alg: 'ed25519', publicBytes: ed.publicBytes, privateBytes: ed.privateBytes,
      message: 'Authorized Operator: Adam', label: 'sig1',
    });
    const decSig = decodeRecords(encodeRecords([sigRec]))[0];
    const verOk = await kp.verifySignedDataCardRecord(decSig.f532_crypto, pubObj);
    assert.equal(verOk.valid, true);
    assert.equal(verOk.message, 'Authorized Operator: Adam');
    const verWrong = await kp.verifySignedDataCardRecord(decSig.f532_crypto, wrongPubObj);
    assert.equal(verWrong.valid, false);

    // 4. Key-Sealed Data Card (Private encrypts + signs -> Public verifies & decodes)
    const sealedRec = await kp.buildKeySealedCardRecord({
      alg: 'ed25519', publicBytes: ed.publicBytes, privateBytes: ed.privateBytes,
      message: 'Top-Secret Sealed Dispatch 532', label: 'seal1',
    });
    const decSealed = decodeRecords(encodeRecords([sealedRec]))[0];
    // Raw hex must NOT contain plaintext ASCII
    assert.ok(!new TextDecoder().decode(decSealed.f532_crypto.data).includes('Top-Secret'));
    const openedOk = await kp.openKeySealedCardRecord(decSealed.f532_crypto, pubObj);
    assert.equal(openedOk.valid, true);
    assert.equal(openedOk.decrypted, true);
    assert.equal(openedOk.message, 'Top-Secret Sealed Dispatch 532');
    const openedWrong = await kp.openKeySealedCardRecord(decSealed.f532_crypto, wrongPubObj);
    assert.equal(openedWrong.valid, false);
    assert.equal(openedWrong.decrypted, false);

    // 5. Confidential Encrypted Data Card (Public encrypts -> Private decrypts) on BOTH Ed25519 (birational map!) AND P-256!
    const encEdRec = await kp.buildEncryptedDataCardRecord({
      alg: 'ed25519', publicBytes: ed.publicBytes, message: 'Confidential via Ed25519->X25519!',
    });
    const decEncEd = decodeRecords(encodeRecords([encEdRec]))[0];
    const decEdOk = await kp.decryptEncryptedDataCardRecord(decEncEd.f532_crypto, unlocked);
    assert.equal(decEdOk.decrypted, true);
    assert.equal(decEdOk.message, 'Confidential via Ed25519->X25519!');

    const encP256Rec = await kp.buildEncryptedDataCardRecord({
      alg: 'p256', publicBytes: p256.publicBytes, message: 'Confidential via ECDH P-256!',
    });
    const decEncP256 = decodeRecords(encodeRecords([encP256Rec]))[0];
    const decP256Ok = await kp.decryptEncryptedDataCardRecord(decEncP256.f532_crypto, p256);
    assert.equal(decP256Ok.decrypted, true);
    assert.equal(decP256Ok.message, 'Confidential via ECDH P-256!');

    // 6. Hidden Post-0xFE field532:crypto (0xF534) alongside a decoy URL on NTAG215
    const hiddenTag = new MockNTAG215();
    const hDrv = new PN532Driver();
    await hDrv.connect(new MockPN532Transport(hiddenTag));
    const hMgr = new TagManager(hDrv);
    const hiddenBlob = kp.packHiddenF532Crypto(sealedRec);
    await hMgr.writeNdef([{ kind: 'uri', prefix: 'https://', uri: 'decoy.example' }], {
      hiddenMode: 'raw',
      hiddenText: fmtHex(hiddenBlob),
      hiddenAsHex: true,
    });
    const hRd = await hMgr.readTag();
    assert.equal(hRd.records.length, 1);
    assert.equal(hRd.records[0].full_uri, 'https://decoy.example');
    assert.equal(hRd.hidden_data.detected, true);
    assert.equal(hRd.hidden_data.hasCryptoCard, true);
    const extracted = kp.extractF532CryptoRecordsFromTag(hRd);
    assert.equal(extracted.length, 1);
    assert.equal(extracted[0].hiddenPostFe, true);
    const openedHidden = await kp.openKeySealedCardRecord(extracted[0].decoded, pubObj);
    assert.equal(openedHidden.valid, true);
    assert.equal(openedHidden.decrypted, true);
    assert.equal(openedHidden.message, 'Top-Secret Sealed Dispatch 532');
  });

  it('builds GET {tag_data} and POST full-JSON tag webhook requests, sorts hooks, and round-trips hooks config JSON', async () => {
    const ls = await import('../js/labs_strange.js');
    const tagJson = { uid: '04 51 22 CC 32 03 89', uid_compact: '045122CC320389', chip: 'NTAG216', records: [{ kind: 'text', text: 'Hi' }] };

    // GET replaces {tag_data} with URL-encoded complete tag JSON
    const getReq = ls.buildTagHookRequest(
      { uid: '045122CC320389', method: 'GET', url: 'https://hook.local/in?payload={tag_data}&u={uid}' },
      tagJson,
    );
    assert.equal(getReq.options.method, 'GET');
    assert.ok(getReq.url.includes(encodeURIComponent(JSON.stringify(tagJson))));
    assert.ok(getReq.url.includes('u=045122CC320389'));

    // POST sends complete tag JSON as body
    const postReq = ls.buildTagHookRequest(
      { uid: '045122CC320389', method: 'POST', url: 'https://hook.local/post' },
      tagJson,
    );
    assert.equal(postReq.options.method, 'POST');
    assert.equal(postReq.options.headers['Content-Type'], 'application/json');
    assert.deepEqual(JSON.parse(postReq.options.body), tagJson);

    // Sorting by URL & UID
    const list = [
      { id: '1', uid: '04BBBB', method: 'POST', url: 'https://z.local/b', label: 'Z' },
      { id: '2', uid: '04AAAA', method: 'GET', url: 'https://a.local/a', label: 'A' },
    ];
    assert.equal(ls.sortTagHooks(list, 'url', 'asc')[0].id, '2');
    assert.equal(ls.sortTagHooks(list, 'url', 'desc')[0].id, '1');
    assert.equal(ls.sortTagHooks(list, 'uid', 'asc')[0].id, '2');

    // Save/Load config JSON round-trip
    const saved = ls.serializeHooksConfig(list);
    const loaded = ls.parseHooksConfig(saved);
    assert.equal(loaded.length, 2);
    assert.equal(loaded[0].uid, '04BBBB');
    assert.equal(loaded[1].method, 'GET');

    // Edge cases: wildcard UID, per-hook enabled=false preservation, GET without placeholder, empty URL error, invalid JSON
    assert.equal(ls.normalizeHookUid(' * '), '*');
    assert.equal(ls.normalizeHookUid('04:51:22 cc 32-03-89'), '045122CC320389');
    const plainGet = ls.buildTagHookRequest({ uid: '*', method: 'GET', url: 'https://hook.local/ping' }, tagJson);
    assert.equal(plainGet.url, 'https://hook.local/ping');
    assert.throws(() => ls.buildTagHookRequest({ uid: '*', method: 'POST', url: '   ' }, tagJson), /empty/);

    const mixedList = [
      { id: 'a', uid: '04 AA', method: 'GET', url: 'https://b.local/2', label: 'Beta', enabled: false },
      { id: 'b', uid: '*', method: 'POST', url: 'https://a.local/1', label: 'Alpha', enabled: true },
    ];
    assert.equal(ls.sortTagHooks(mixedList, 'method', 'asc')[0].method, 'GET');
    assert.equal(ls.sortTagHooks(mixedList, 'label', 'asc')[0].label, 'Alpha');
    const rtMixed = ls.parseHooksConfig(ls.serializeHooksConfig(mixedList));
    assert.equal(rtMixed[0].uid, '04AA');
    assert.equal(rtMixed[0].enabled, false);
    assert.equal(rtMixed[1].uid, '*');
    assert.equal(rtMixed[1].enabled, true);
    const fromArray = ls.parseHooksConfig(JSON.stringify([{ uid: '04CC', url: 'https://c.local', method: 'GET' }, { uid: '', url: 'https://skip' }]));
    assert.equal(fromArray.length, 1);
    assert.throws(() => ls.parseHooksConfig('{"not_hooks": 123}'), /Invalid hooks config/);
  });

  it('covers OpenSSH private key parser, P-384/X25519/RSA-2048, JWK/Hex formats, tamper detection & unprotected private key cards', async () => {
    const kp = await import('../js/keypair_lab.js');
    const { RECORD_DOCS } = await import('../js/ndefdocs.js');
    assert.ok(RECORD_DOCS.f532_crypto && RECORD_DOCS.f532_crypto.fields.card_type);

    // 1. Synthetic unencrypted OpenSSH private key (openssh-key-v1\0, ssh-ed25519) + encrypted rejection
    const sshStr = (b) => {
      const len = new Uint8Array([(b.length >>> 24) & 0xFF, (b.length >>> 16) & 0xFF, (b.length >>> 8) & 0xFF, b.length & 0xFF]);
      return concatBytes(len, b);
    };
    const enc = new TextEncoder();
    const ed = await kp.generateKeypair('ed25519', 'ssh-test');
    const pubBlob = concatBytes(sshStr(enc.encode('ssh-ed25519')), sshStr(ed.publicBytes));
    const check = new Uint8Array([0x12, 0x34, 0x56, 0x78]);
    const privInner = concatBytes(
      check, check,
      sshStr(enc.encode('ssh-ed25519')),
      sshStr(ed.publicBytes),
      sshStr(concatBytes(ed.privateBytes, ed.publicBytes)),
      sshStr(enc.encode('adam@linux')),
    );
    const opensshDer = concatBytes(
      enc.encode('openssh-key-v1\0'),
      sshStr(enc.encode('none')),
      sshStr(enc.encode('none')),
      sshStr(new Uint8Array(0)),
      new Uint8Array([0, 0, 0, 1]),
      sshStr(pubBlob),
      sshStr(privInner),
    );
    const b64 = Buffer.from(opensshDer).toString('base64');
    const opensshPem = `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}\n-----END OPENSSH PRIVATE KEY-----`;
    const parsedOpenSsh = await kp.parseAnyKey(opensshPem);
    assert.equal(parsedOpenSsh.role, 'private');
    assert.equal(parsedOpenSsh.alg, 'ed25519');
    assert.equal(parsedOpenSsh.keyIdHex, ed.keyIdHex);
    assert.equal(parsedOpenSsh.label, 'adam@linux');

    // Encrypted OpenSSH key must throw a clear message
    const encOpenSshDer = concatBytes(
      enc.encode('openssh-key-v1\0'),
      sshStr(enc.encode('aes256-ctr')),
      sshStr(enc.encode('bcrypt')),
      sshStr(new Uint8Array(4)),
      new Uint8Array([0, 0, 0, 1]),
      sshStr(pubBlob),
      sshStr(privInner),
    );
    const encOpenSshPem = `-----BEGIN OPENSSH PRIVATE KEY-----\n${Buffer.from(encOpenSshDer).toString('base64')}\n-----END OPENSSH PRIVATE KEY-----`;
    await assert.rejects(() => kp.parseAnyKey(encOpenSshPem), /passphrase-encrypted/);

    // 2. JWK & Raw Hex parsing + PEM SPKI formatting
    const pubPem = kp.formatPublicKeyPem('ed25519', ed.publicBytes);
    const parsedPemPub = await kp.parseAnyKey(pubPem);
    assert.equal(parsedPemPub.keyIdHex, ed.keyIdHex);

    const rawHexPriv = await kp.parseAnyKey(fmtHex(ed.privateBytes), { hintAlg: 'ed25519', hintRole: 'private' });
    assert.equal(rawHexPriv.role, 'private');
    assert.equal(rawHexPriv.keyIdHex, ed.keyIdHex);

    const jwkPub = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x: Buffer.from(ed.publicBytes).toString('base64url'), kid: 'jwk-1' });
    const parsedJwk = await kp.parseAnyKey(jwkPub);
    assert.equal(parsedJwk.role, 'public');
    assert.equal(parsedJwk.keyIdHex, ed.keyIdHex);
    assert.equal(parsedJwk.label, 'jwk-1');

    await assert.rejects(() => kp.parseAnyKey('not-a-valid-key'), /Unrecognized key format/);

    // 3. X25519 keypair match + Pub->Priv encryption + tamper rejection
    const xk = await kp.generateKeypair('x25519', 'x25519-test');
    const xkOther = await kp.generateKeypair('x25519', 'x25519-other');
    const xMatchOk = await kp.verifyKeypairMatch(xk, xk);
    assert.equal(xMatchOk.matched, true);
    const xMatchNo = await kp.verifyKeypairMatch(xk, xkOther);
    assert.equal(xMatchNo.matched, false);

    const xEncRec = await kp.buildEncryptedDataCardRecord({ alg: 'x25519', publicBytes: xk.publicBytes, message: 'X25519 Secret' });
    const xDecRec = decodeRecords(encodeRecords([xEncRec]))[0];
    const xDecOk = await kp.decryptEncryptedDataCardRecord(xDecRec.f532_crypto, xk);
    assert.equal(xDecOk.decrypted, true);
    assert.equal(xDecOk.message, 'X25519 Secret');
    // Tamper ciphertext byte
    const xTampered = new Uint8Array(xDecRec.f532_crypto.data);
    xTampered[xTampered.length - 1] ^= 0xFF;
    const xDecTampered = await kp.decryptEncryptedDataCardRecord({ ...xDecRec.f532_crypto, data: xTampered }, xk);
    assert.equal(xDecTampered.decrypted, false);

    // 4. P-384 & RSA-2048 end-to-end (sign, seal, encrypt, match)
    const p384 = await kp.generateKeypair('p384', 'p384-test');
    assert.equal((await kp.verifyKeypairMatch(p384, p384)).matched, true);
    assert.equal((await kp.verifyKeypairMatch(p384, ed)).matched, false); // algorithm mismatch

    const rsa = await kp.generateKeypair('rsa2048', 'rsa-test');
    assert.equal((await kp.verifyKeypairMatch(rsa, rsa)).matched, true);
    const rsaSigRec = await kp.buildSignedDataCardRecord({ alg: 'rsa2048', publicBytes: rsa.publicBytes, privateBytes: rsa.privateBytes, message: 'RSA Signed OK' });
    const rsaSigDec = decodeRecords(encodeRecords([rsaSigRec]))[0];
    const rsaSigVer = await kp.verifySignedDataCardRecord(rsaSigDec.f532_crypto, rsa);
    assert.equal(rsaSigVer.valid, true);
    assert.equal(rsaSigVer.message, 'RSA Signed OK');
    // Tamper signed message byte
    const rsaTampered = new Uint8Array(rsaSigDec.f532_crypto.data);
    rsaTampered[rsaTampered.length - 1] ^= 0x01;
    assert.equal((await kp.verifySignedDataCardRecord({ ...rsaSigDec.f532_crypto, data: rsaTampered }, rsa)).valid, false);

    const rsaEncRec = await kp.buildEncryptedDataCardRecord({ alg: 'rsa2048', publicBytes: rsa.publicBytes, message: 'RSA-OAEP Secret' });
    const rsaEncDec = decodeRecords(encodeRecords([rsaEncRec]))[0];
    const rsaDecOk = await kp.decryptEncryptedDataCardRecord(rsaEncDec.f532_crypto, rsa);
    assert.equal(rsaDecOk.decrypted, true);
    assert.equal(rsaDecOk.message, 'RSA-OAEP Secret');

    // 5. Unprotected Private Key card unlocks without password + malformed payload guard
    const unprotPriv = await kp.buildPrivateKeyCardRecord({ alg: 'ed25519', publicBytes: ed.publicBytes, privateBytes: ed.privateBytes, password: '' });
    const unprotDec = decodeRecords(encodeRecords([unprotPriv]))[0];
    assert.equal(unprotDec.password_protected, false);
    const unprotUnlocked = await kp.unlockPrivateKeyCardRecord(unprotDec.f532_crypto, '');
    assert.equal(unprotUnlocked.keyIdHex, ed.keyIdHex);

    assert.throws(() => kp.decodeF532CryptoPayload(new Uint8Array(8)), /shorter than 16-byte header/);
    assert.deepEqual(kp.extractF532CryptoRecordsFromTag({ records: [] }), []);
  });

  it('encodes and decodes BLE OOB and all 6 URI-scheme helpers (Social, FaceTime, Shortcut, Address, Top-5 Crypto, Search)', async () => {
    const { RECORD_DOCS } = await import('../js/ndefdocs.js');
    for (const k of ['ble_oob', 'social', 'facetime', 'shortcut', 'address', 'crypto_uri', 'search']) {
      assert.ok(RECORD_DOCS[k] && RECORD_DOCS[k].summary && Object.keys(RECORD_DOCS[k].fields).length > 0, `Missing RECORD_DOCS.${k}`);
    }

    // 1. BLE OOB (application/vnd.bluetooth.le.oob) with Public & Random addr, LE Role, Name, and 16B TK
    const tk = '00112233445566778899AABBCCDDEEFF';
    const bleRecs = decodeRecords(encodeRecords([
      { kind: 'ble_oob', mac: 'AA:BB:CC:DD:EE:FF', addr_type: 'random', le_role: 'central_preferred', name: 'FieldSensor', tk_hex: tk },
      { kind: 'ble_oob', mac: '11:22:33:44:55:66', addr_type: 'public', le_role: 'peripheral_only', name: 'Beacon' },
    ]));
    assert.equal(bleRecs[0].kind, 'ble_oob');
    assert.equal(bleRecs[0].type_str, 'application/vnd.bluetooth.le.oob');
    assert.equal(bleRecs[0].mac, 'AA:BB:CC:DD:EE:FF');
    assert.equal(bleRecs[0].addr_type, 'random');
    assert.equal(bleRecs[0].le_role, 'central_preferred');
    assert.equal(bleRecs[0].name, 'FieldSensor');
    assert.equal(bleRecs[0].tk_hex.replace(/\s+/g, ''), tk);
    assert.equal(bleRecs[1].addr_type, 'public');
    assert.equal(bleRecs[1].le_role, 'peripheral_only');

    // 2. Social Profile URI helper
    const socRecs = decodeRecords(encodeRecords([
      { kind: 'social', platform: 'github', handle: '@ajrisi' },
      { kind: 'social', platform: 'x', handle: '@field532' },
      { kind: 'social', platform: 'youtube', handle: 'nfc_channel' },
    ]));
    assert.equal(socRecs[0].full_uri, 'https://github.com/ajrisi');
    assert.equal(socRecs[1].full_uri, 'https://x.com/field532');
    assert.equal(socRecs[2].full_uri, 'https://youtube.com/@nfc_channel');

    // 3. FaceTime Video & Audio
    const ftRecs = decodeRecords(encodeRecords([
      { kind: 'facetime', mode: 'video', target: '+15551234567' },
      { kind: 'facetime', mode: 'audio', target: 'ada@icloud.com' },
    ]));
    assert.equal(ftRecs[0].kind, 'facetime');
    assert.equal(ftRecs[0].mode, 'video');
    assert.equal(ftRecs[0].target, '+15551234567');
    assert.equal(ftRecs[1].kind, 'facetime');
    assert.equal(ftRecs[1].mode, 'audio');
    assert.equal(ftRecs[1].target, 'ada@icloud.com');

    // 4. Apple Shortcut
    const scRecs = decodeRecords(encodeRecords([
      { kind: 'shortcut', name: 'Unlock Lab', input: 'desk-1' },
      { kind: 'shortcut', name: 'Morning' },
    ]));
    assert.equal(scRecs[0].kind, 'shortcut');
    assert.equal(scRecs[0].name, 'Unlock Lab');
    assert.equal(scRecs[0].input, 'desk-1');
    assert.equal(scRecs[1].kind, 'shortcut');
    assert.equal(scRecs[1].name, 'Morning');
    assert.equal(scRecs[1].input, '');

    // 5. Street Address (geo:0,0?q=...) without breaking normal geo:lat,lon
    const addrRecs = decodeRecords(encodeRecords([
      { kind: 'address', address: '1600 Amphitheatre Pkwy, Mountain View, CA' },
      { kind: 'geo', lat: '37.422', lon: '-122.084', query: 'HQ' },
    ]));
    assert.equal(addrRecs[0].kind, 'address');
    assert.equal(addrRecs[0].address, '1600 Amphitheatre Pkwy, Mountain View, CA');
    assert.equal(addrRecs[1].kind, 'geo');
    assert.equal(addrRecs[1].lat, '37.422');

    // 6. Cryptocurrency Payment URIs (BTC, ETH, SOL, LTC)
    const cryptoInputs = [
      { kind: 'crypto_uri', network: 'bitcoin', address: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh', amount: '0.005', label: 'Coffee' },
      { kind: 'crypto_uri', network: 'ethereum', address: '0x71C7656EC7ab88b098defB751B7401B5f6d8976F', amount: '0.1', label: 'Tip' },
      { kind: 'crypto_uri', network: 'solana', address: '7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV', amount: '1.5', label: 'Lab' },
      { kind: 'crypto_uri', network: 'litecoin', address: 'ltc1qexampleaddress000000000000000000', amount: '0.25', label: 'LTC' },
    ];
    const cryptoRecs = decodeRecords(encodeRecords(cryptoInputs));
    for (let i = 0; i < cryptoInputs.length; i++) {
      assert.equal(cryptoRecs[i].kind, 'crypto_uri');
      assert.equal(cryptoRecs[i].network, cryptoInputs[i].network);
      assert.equal(cryptoRecs[i].address, cryptoInputs[i].address);
      assert.equal(cryptoRecs[i].amount, cryptoInputs[i].amount);
      assert.equal(cryptoRecs[i].label, cryptoInputs[i].label);
    }
    assert.ok(cryptoRecs[1].full_uri.includes('value=0.1')); // EIP-681 uses value=

    // 7. Web Search URI helper
    const searchRecs = decodeRecords(encodeRecords([
      { kind: 'search', engine: 'google', query: 'PN532 NFC' },
      { kind: 'search', engine: 'duckduckgo', query: 'ISO 14443-A' },
      { kind: 'search', engine: 'wikipedia', query: 'Near-field communication' },
    ]));
    assert.equal(searchRecs[0].full_uri, 'https://www.google.com/search?q=PN532%20NFC');
    assert.equal(searchRecs[1].full_uri, 'https://duckduckgo.com/?q=ISO%2014443-A');
    assert.equal(searchRecs[2].full_uri, 'https://en.wikipedia.org/wiki/Special:Search?search=Near-field%20communication');
  });

  it('validates all 31 NDEF record types including Windows LaunchApp, Matter, Wi-Fi DPP, NDPP, Handover Hs, RTD Sig, and TOTP', async () => {
    const { RECORD_DOCS } = await import('../js/ndefdocs.js');
    const all31Kinds = [
      'text', 'uri', 'wifi', 'vcard', 'calendar', 'smart_poster', 'email', 'tel', 'sms',
      'geo', 'address', 'bluetooth', 'ble_oob', 'social', 'facetime', 'shortcut',
      'crypto_uri', 'search', 'totp', 'matter', 'wifi_dpp', 'ndpp', 'windows_launch',
      'handover', 'signature', 'aar', 'mime', 'external', 'f532_crypto', 'absolute_uri', 'raw',
    ];
    assert.equal(all31Kinds.length, 31);
    for (const k of all31Kinds) {
      assert.ok(RECORD_DOCS[k] && RECORD_DOCS[k].summary, `Missing RECORD_DOCS.${k}`);
    }

    // 1. Windows LaunchApp (windows.com:LaunchApp)
    const winDec = decodeRecords(encodeRecords([
      { kind: 'windows_launch', platform: 'Windows', app_id: 'Contoso.App_8wekyb3d8bbwe!App', args: 'tab=main' },
    ]))[0];
    assert.equal(winDec.kind, 'windows_launch');
    assert.equal(winDec.type_str, 'windows.com:LaunchApp');
    assert.equal(winDec.platform, 'Windows');
    assert.equal(winDec.app_id, 'Contoso.App_8wekyb3d8bbwe!App');
    assert.equal(winDec.args, 'tab=main');

    // 2. Matter Smart Home Commissioning (MT:...)
    const matterDec = decodeRecords(encodeRecords([
      { kind: 'matter', payload: 'Y.K9042C00KA0648G00' },
    ]))[0];
    assert.equal(matterDec.kind, 'matter');
    assert.equal(matterDec.payload, 'MT:Y.K9042C00KA0648G00');

    // 3. Wi-Fi Easy Connect / DPP (DPP:...;;)
    const dppDec = decodeRecords(encodeRecords([
      { kind: 'wifi_dpp', channel: '81/1', mac: 'AA:BB:CC:DD:EE:FF', info: 'Sensor1', pubkey: 'MDkwEwYHKoZIzj0CAQ==' },
    ]))[0];
    assert.equal(dppDec.kind, 'wifi_dpp');
    assert.equal(dppDec.channel, '81/1');
    assert.equal(dppDec.mac, 'AABBCCDDEEFF');
    assert.equal(dppDec.info, 'Sensor1');
    assert.equal(dppDec.pubkey, 'MDkwEwYHKoZIzj0CAQ==');

    // 4. NFC Digital Product Passport (text/ndpp)
    const ndppDec = decodeRecords(encodeRecords([
      { kind: 'ndpp', product: 'EcoJacket', gtin: '01234567890128', serial: 'SN-42', materials: '100% Recycled', url: 'https://dpp.example/42', notes: 'EU ESPR' },
    ]))[0];
    assert.equal(ndppDec.kind, 'ndpp');
    assert.equal(ndppDec.type_str, 'text/ndpp');
    assert.equal(ndppDec.product, 'EcoJacket');
    assert.equal(ndppDec.gtin, '01234567890128');
    assert.equal(ndppDec.serial, 'SN-42');
    assert.equal(ndppDec.materials, '100% Recycled');

    // 5. NFC Forum Connection Handover Select (Hs)
    const hsDec = decodeRecords(encodeRecords([
      { kind: 'handover', handover_type: 'Hs', version: '1.3', carrier_refs: 'bt0,wifi0', cps: '1' },
    ]))[0];
    assert.equal(hsDec.kind, 'handover');
    assert.equal(hsDec.handover_type, 'Hs');
    assert.equal(hsDec.version, '1.3');
    assert.equal(hsDec.carriers.length, 2);

    // 6. NFC Forum RTD Signature (Sig)
    const sigDec = decodeRecords(encodeRecords([
      { kind: 'signature', version: '1', sig_type_id: '10', sig_hex: 'DEADBEEFCAFEBABE' },
    ]))[0];
    assert.equal(sigDec.kind, 'signature');
    assert.equal(sigDec.version, 1);
    assert.equal(sigDec.sig_type, 'ECDSA-P256');

    // 7. TOTP / 2FA Seed (otpauth://totp/...)
    const totpDec = decodeRecords(encodeRecords([
      { kind: 'totp', issuer: 'Field532', account: 'adam@lab', secret: 'JBSW Y3DP EHPK 3PXP', digits: '8', period: '60' },
    ]))[0];
    assert.equal(totpDec.kind, 'totp');
    assert.equal(totpDec.issuer, 'Field532');
    assert.equal(totpDec.account, 'adam@lab');
    assert.equal(totpDec.secret, 'JBSWY3DPEHPK3PXP');
    assert.equal(totpDec.digits, '8');
    assert.equal(totpDec.period, '60');

    // 8. Seamless Read + Edit-in-Write re-encode + Save/Load (.json, .ndef, Flipper .nfc) for ALL new record types!
    const allNewRecords = [
      { kind: 'ble_oob', mac: 'AA:BB:CC:DD:EE:FF', addr_type: 'random', le_role: 'central_preferred', name: 'BLE1' },
      { kind: 'social', platform: 'github', handle: 'ajrisi' },
      { kind: 'facetime', mode: 'audio', target: '+15551234567' },
      { kind: 'shortcut', name: 'LabPing', input: 'ok' },
      { kind: 'address', address: '1 Infinite Loop' },
      { kind: 'crypto_uri', network: 'bitcoin', address: 'bc1qtest123', amount: '0.01', label: 'Tip' },
      { kind: 'search', engine: 'duckduckgo', query: 'field532' },
      { kind: 'totp', issuer: 'Lab', account: 'op', secret: 'JBSWY3DPEHPK3PXP', digits: '6', period: '30' },
      { kind: 'matter', payload: 'MT:Y.K9042C00KA0648G00' },
      { kind: 'wifi_dpp', channel: '81/1', mac: '112233445566', pubkey: 'MDkwEw==' },
      { kind: 'ndpp', product: 'TagX', gtin: '00112233', serial: 'S1', materials: 'PET' },
      { kind: 'windows_launch', platform: 'Windows', app_id: 'App.Id!Main', args: 'v=1' },
      { kind: 'handover', handover_type: 'Hs', version: '1.3', carrier_refs: 'bt0,wifi0', cps: '1' },
      { kind: 'signature', version: '1', sig_type_id: '10', sig_hex: 'DEADBEEF' },
    ];
    // Read -> Edit in Write (re-encode decoded dicts) -> Read again
    const firstPass = decodeRecords(encodeRecords(allNewRecords));
    assert.deepEqual(firstPass.map((r) => r.kind), allNewRecords.map((r) => r.kind));
    assert.equal(firstPass[1].platform, 'github');
    assert.equal(firstPass[1].handle, 'ajrisi');
    assert.equal(firstPass[6].engine, 'duckduckgo');
    assert.equal(firstPass[6].query, 'field532');
    assert.equal(firstPass[12].carrier_refs, 'bt0,wifi0');
    assert.equal(firstPass[13].sig_hex.replace(/\s+/g, ''), 'DEADBEEF');

    const reEncoded = encodeRecords(firstPass);
    const secondPass = decodeRecords(reEncoded);
    assert.deepEqual(secondPass.map((r) => r.kind), allNewRecords.map((r) => r.kind));

    // Raw .ndef import
    const ndefLoaded = importRawBinary(reEncoded, 'all_new.ndef');
    assert.deepEqual(ndefLoaded.records.map((r) => r.kind), allNewRecords.map((r) => r.kind));

    // Field532 JSON export & import
    const jsonLoaded = importTagJson(exportTagJson(ndefLoaded));
    assert.deepEqual(jsonLoaded.records.map((r) => r.kind), allNewRecords.map((r) => r.kind));

    // NTAG215 Write -> Read -> Flipper .nfc Export -> Import (subset fitting 504B)
    const nfcTag = new MockNTAG215();
    const nfcDrv = new PN532Driver();
    await nfcDrv.connect(new MockPN532Transport(nfcTag));
    const nfcMgr = new TagManager(nfcDrv);
    await nfcMgr.writeNdef([allNewRecords[0], allNewRecords[1], allNewRecords[6], allNewRecords[8], allNewRecords[10]]);
    const nfcRd = await nfcMgr.readTag();
    const nfcReimported = importFlipperNfc(exportFlipperNfc(nfcRd));
    assert.deepEqual(nfcReimported.records.map((r) => r.kind), ['ble_oob', 'social', 'search', 'matter', 'ndpp']);
  });
});

describe('Suite 22: Air-Gapped Gaming & Proprietary Tag Classifier + 532B/572B/512B Dumps', () => {
  it('classifies live PN532 Amiibo reads and 532B/572B NTAG215 binary dumps with 32B NXP signature extraction', async () => {
    // 1. Live PN532 readTag() on MockNTAG215 formatted as a Legend of Zelda Amiibo Figure
    const mockAmiibo = new MockNTAG215();
    mockAmiibo.pages[2] = parseHex('00 00 0F E0'); // Static lock
    mockAmiibo.pages[3] = parseHex('F1 10 FF EE'); // Amiibo CC
    mockAmiibo.pages[21] = parseHex('01 00 00 00'); // Head: Zelda / Figure (0x00)
    mockAmiibo.pages[22] = parseHex('00 04 09 02'); // Tail: Model 0x0004, Series 0x09 (The Legend of Zelda), 0x02
    mockAmiibo.pages[130] = parseHex('01 00 0F BD'); // Dynamic lock
    mockAmiibo.pages[131] = parseHex('00 00 00 04'); // AUTH0 = 4

    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(mockAmiibo));
    const mgr = new TagManager(drv);
    const liveRd = await mgr.readTag();
    assert.equal(liveRd.chip, 'NTAG215');
    assert.ok(liveRd.proprietary_tag);
    assert.equal(liveRd.proprietary_tag.kind, 'gaming_amiibo');
    assert.equal(liveRd.proprietary_tag.amiibo.id_hex, '0100000000040902');
    assert.equal(liveRd.proprietary_tag.amiibo.series_name, 'The Legend of Zelda');
    assert.equal(liveRd.proprietary_tag.amiibo.figure_type_name, 'Figure');
    assert.equal(liveRd.proprietary_tag.amiibo.model_number, 4);

    // 2. 532B truncated NTAG215 Amiibo dump
    const dump532 = new Uint8Array(532);
    dump532.set(parseHex('04 11 22 33 44 55 66 77'), 0);
    dump532.set(parseHex('00 00 0F E0'), 2 * 4);
    dump532.set(parseHex('F1 10 FF EE'), 3 * 4);
    dump532.set(parseHex('00 00 00 01'), 21 * 4); // Card (0x01)
    dump532.set(parseHex('00 01 05 02'), 22 * 4); // Series 0x05 (Animal Crossing)
    const imp532 = importRawBinary(dump532, 'card_532.bin');
    assert.equal(imp532.chip, 'NTAG215');
    assert.equal(imp532.proprietary_tag.kind, 'gaming_amiibo');
    assert.equal(imp532.proprietary_tag.amiibo.series_name, 'Animal Crossing');
    assert.equal(imp532.proprietary_tag.amiibo.figure_type_name, 'Card');

    // 3. 572B NTAG215 Amiibo dump (540B + 32B appended NXP originality signature)
    const dump572 = new Uint8Array(572);
    dump572.set(dump532, 0);
    dump572.set(new Uint8Array(32).fill(0xAA), 540);
    const imp572 = importRawBinary(dump572, 'figure_572.bin');
    assert.equal(imp572.chip, 'NTAG215');
    assert.equal(imp572.pages.length, 135);
    assert.equal(imp572.signature.replace(/\s+/g, '').length, 64);
    assert.equal(imp572.signature_verified, false); // synthetic 0xAA sig does not verify against NXP ECDSA key
    assert.equal(imp572.proprietary_tag.kind, 'gaming_amiibo');
  });

  it('classifies LEGO Dimensions, Disney Infinity (320B), Skylanders (1024B), Topaz 512 (512B), and Generic Non-NDEF binary tags', async () => {
    // 1. LEGO Dimensions Vehicle/Gadget (180B NTAG213, Page 38 = 00 01 00 00)
    const legoVeh = new Uint8Array(180);
    legoVeh.set(parseHex('04 AA BB CC DD EE FF 00'), 0);
    legoVeh.set(parseHex('12 34 56 78'), 36 * 4);
    legoVeh.set(parseHex('9A BC DE F0'), 37 * 4);
    legoVeh.set(parseHex('00 01 00 00'), 38 * 4);
    legoVeh.set(parseHex('00 00 00 2B'), 41 * 4);
    const impLegoVeh = importRawBinary(legoVeh, 'batmobile.bin');
    assert.equal(impLegoVeh.proprietary_tag.kind, 'gaming_lego_dimensions');
    assert.equal(impLegoVeh.proprietary_tag.lego_dimensions.subtype, 'vehicle_gadget');

    // 2. LEGO Dimensions Character (AUTH0=0x2B, Page 38 = 00 00 00 00)
    const legoChar = new Uint8Array(legoVeh);
    legoChar.set(parseHex('00 00 00 00'), 38 * 4);
    const impLegoChar = importRawBinary(legoChar, 'batman.bin');
    assert.equal(impLegoChar.proprietary_tag.kind, 'gaming_lego_dimensions');
    assert.equal(impLegoChar.proprietary_tag.lego_dimensions.subtype, 'character');

    // 3. Disney Infinity (320B MIFARE Classic Mini, SAK 0x09)
    const diBuf = new Uint8Array(320);
    diBuf.set(parseHex('11 22 33 44'), 0);
    diBuf[4] = 0x11 ^ 0x22 ^ 0x33 ^ 0x44;
    diBuf[5] = 0x09;
    diBuf.set(parseHex('DE AD BE EF 01 02 03 04'), 16);
    const impDi = importRawBinary(diBuf, 'infinity.mfd');
    assert.equal(impDi.proprietary_tag.kind, 'gaming_disney_infinity');
    assert.equal(impDi.proprietary_tag.confidence, 'High');

    // 4. Skylanders (1024B MIFARE Classic 1K, Sector 0 Key A 4B0B20107CCB, Block 1 Toy Type 0x0004)
    const skyBuf = new Uint8Array(1024);
    skyBuf.set(parseHex('AA BB CC DD'), 0);
    skyBuf[4] = 0xAA ^ 0xBB ^ 0xCC ^ 0xDD;
    skyBuf[5] = 0x08;
    skyBuf.set(parseHex('04 00 00 00 00 00 00 00 00 00 00 00 01 00 12 34'), 16); // Toy Type 0x0004 (Spyro)
    skyBuf.set(parseHex('4B 0B 20 10 7C CB'), 48); // Sector 0 trailer Key A
    const impSky = importRawBinary(skyBuf, 'spyro.dmp');
    assert.equal(impSky.proprietary_tag.kind, 'gaming_skylanders');
    assert.equal(impSky.proprietary_tag.skylanders.toy_type_id, 4);

    // 5. Topaz 512 (512B raw dump)
    const t512 = new Uint8Array(512);
    t512.set(parseHex('12 00 11 22 33 44'), 0);
    t512.set(parseHex('AA BB CC DD EE FF 11 22 33 44 55 66 77 88 99 01'), 16);
    const impT512 = importRawBinary(t512, 'rumble_u.bin');
    assert.equal(impT512.chip, 'Topaz 512');
    assert.equal(impT512.proprietary_tag.kind, 'gaming_topaz512');

    // 6. Generic Non-NDEF Proprietary Binary Tag with printable ASCII strings & entropy
    const genBuf = new Uint8Array(540);
    genBuf.set(parseHex('04 01 02 03 04 05 06 07'), 0);
    genBuf.set(new TextEncoder().encode('CUSTOM_GAME_SAVE_V2'), 16);
    const impGen = importRawBinary(genBuf, 'custom_raw.bin');
    assert.equal(impGen.proprietary_tag.kind, 'proprietary_binary');
    assert.ok(impGen.proprietary_tag.binary.nonZeroBytes > 0);
    assert.ok(impGen.proprietary_tag.binary.asciiStrings.includes('CUSTOM_GAME_SAVE_V2'));

    // 7. Memory Explorer (memdocs.js) byte-level documentation for Amiibo, LEGO Dimensions, Skylanders & Disney Infinity
    const amiibo532 = new Uint8Array(532);
    amiibo532.set(parseHex('04 11 22 33 44 55 66 77'), 0);
    amiibo532.set(parseHex('00 00 0F E0'), 2 * 4);
    amiibo532.set(parseHex('F1 10 FF EE'), 3 * 4);
    amiibo532.set(parseHex('01 00 00 00'), 21 * 4);
    amiibo532.set(parseHex('00 04 09 02'), 22 * 4);
    const amiTag = importRawBinary(amiibo532, 'zelda.bin');
    assert.ok(describeType2Byte(amiTag, 3, 0).byteDesc.includes('Nintendo Amiibo'));
    assert.ok(describeType2Byte(amiTag, 21, 3).byteDesc.includes('Figure'));
    assert.ok(describeType2Byte(amiTag, 22, 2).byteDesc.includes('The Legend of Zelda'));
    assert.ok(describeType2Byte(impLegoVeh, 38, 1).byteDesc.includes('Vehicle / Gadget'));
    assert.ok(describeMifareClassicByte(impSky, 0, 1, 0).title.includes('Skylanders Figure Header'));
    assert.ok(describeMifareClassicByte(impDi, 0, 1, 0).title.includes('Disney Infinity Figure Header'));
  });

  it('runs and stops CardEmulator cleanly in Simulator Mode without spin-looping', async () => {
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(new MockNTAG215()));
    const emu = new CardEmulator(drv);
    await emu.start(parseHex('D1010B55046578616D706C652E636F6D'), { protocol: 'type4', uidHex: '112233' });
    assert.equal(emu.running, true);
    await new Promise((r) => setTimeout(r, 60));
    // No external reader queued -> tapCount must remain 0 (no 0ms spin-loop)
    assert.equal(emu.tapCount, 0);
    const t0 = Date.now();
    await emu.stop();
    const stopMs = Date.now() - t0;
    assert.equal(emu.running, false);
    assert.ok(stopMs < 500, `Expected fast ACK-aborted stop, got ${stopMs}ms`);
  });

  it('never classifies blank/general NFC tags as gaming tags, and identifies 2048B Kirby Air Riders as NTAG I2C Plus 2K by data alone', async () => {
    // 1. Blank simulator MockNTAG215 (empty NDEF TLV 03 00 FE 00) -> proprietary_tag MUST be null
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(new MockNTAG215()));
    const mgr = new TagManager(drv);
    const blankTag = await mgr.readTag();
    assert.equal(blankTag.proprietary_tag, null);

    // 2. General NDEF tag (URI record) -> proprietary_tag MUST be null
    await mgr.writeNdef([{ kind: 'uri', prefix: 'https://', uri: 'example.com' }]);
    const generalTag = await mgr.readTag();
    assert.equal(generalTag.proprietary_tag, null);

    // 3. Kirby Air Riders 2048B binary dump -> NTAG I2C Plus 2K (NT3H2211) + Amiibo v3 + Machine ID from data alone
    const kar = new Uint8Array(2048);
    kar.set(parseHex('04 2A 35 2A AB 1F 90 00 44 00 0F E0 F1 10 FF EE'), 0);
    kar.set(parseHex('1F 00 00 00'), 21 * 4); // Kirby head
    kar.set(parseHex('04 C4 1E 03'), 22 * 4); // Series 0x1E (Kirby Air Riders), Format 0x03 (v3/2K)
    kar.set(parseHex('01 00 FF 00'), 226 * 4); // 0xE2 Dyn Lock
    kar.set(parseHex('00 00 00 04'), 227 * 4); // 0xE3 CFG0 (AUTH0=4)
    kar.set(parseHex('07 00 00 00'), 228 * 4); // 0xE4 CFG1
    kar.set(parseHex('08 00 00 00'), 231 * 4); // 0xE7 PT_I2C
    kar.set(parseHex('01 00 F8 48'), 232 * 4); // 0xE8 NT3H2211 Config Regs
    kar.set(parseHex('08 01 00 00'), 233 * 4); // 0xE9 NT3H2211 Config Regs
    kar.set(parseHex('02 00 4C 98'), 240 * 4); // 0xF0 SRAM Machine ID = Warp Star
    const impKar = importRawBinary(kar, 'kirby_warp.bin');
    assert.equal(impKar.chip, 'NTAG I2C Plus 2K');
    assert.equal(impKar.pages.length, 512);
    assert.equal(impKar.proprietary_tag.kind, 'gaming_amiibo');
    assert.equal(impKar.proprietary_tag.is_gaming, true);
    assert.equal(impKar.proprietary_tag.amiibo.is_i2c_2k, true);
    assert.equal(impKar.proprietary_tag.amiibo.format_version, 0x03);
    assert.equal(impKar.proprietary_tag.amiibo.series_name, 'Kirby Air Riders');
    assert.equal(impKar.proprietary_tag.amiibo.machine_name, 'Warp Star');
    assert.ok(describeType2Byte(impKar, 22, 3).byteDesc.includes('NTAG I2C Plus 2K'));
    assert.ok(describeType2Byte(impKar, 232, 2).byteName.includes('SRAM_MIRROR_BLOCK'));
    assert.ok(describeType2Byte(impKar, 240, 0).title.includes('Warp Star'));
    assert.ok(describeType2Byte(impKar, 256, 0).title.includes('Sector 1'));
  });
});

describe('Suite 23: Amiibo Forensics Fixes, NT3H I2C Headers, Bundles, Credentials & Amiibo Crypto Engine', () => {
  it('rejects Amiibo retail key files and detects/unpacks multi-tag Amiibo bundles', () => {
    const unfixed = new Uint8Array(80);
    unfixed.set(new TextEncoder().encode('unfixed infos'), 0x10);
    const locked = new Uint8Array(80);
    locked.set(new TextEncoder().encode('locked secret'), 0x10);
    const combined = concatBytes(unfixed, locked);

    assert.equal(detectAmiiboKeyFile(unfixed)?.kind, 'amiibo_key_unfixed');
    assert.equal(detectAmiiboKeyFile(locked)?.kind, 'amiibo_key_locked');
    assert.equal(detectAmiiboKeyFile(combined)?.kind, 'amiibo_key_retail');
    assert.throws(() => importRawBinary(unfixed, 'unfixed-info.bin'), /decryption key file/i);
    assert.throws(() => importRawBinary(locked, 'locked-secret.bin'), /decryption key file/i);
    assert.throws(() => importRawBinary(combined, 'key_retail.bin'), /decryption key file/i);

    // Build a 2-slot 572B Amiibo bundle with blank 0xFF signature padding
    const makeSlot = (uidBytes, headHex, tailHex) => {
      const slot = new Uint8Array(572);
      const { bcc0, bcc1 } = computeBcc(uidBytes);
      slot.set([uidBytes[0], uidBytes[1], uidBytes[2], bcc0, uidBytes[3], uidBytes[4], uidBytes[5], uidBytes[6]], 0);
      slot.set([bcc1, 0x48, 0x0F, 0xE0], 8);
      slot.set(parseHex('F1 10 FF EE'), 12);
      slot.set(parseHex(headHex), 21 * 4);
      slot.set(parseHex(tailHex), 22 * 4);
      slot.set(parseHex('01 00 0F BF'), 130 * 4); // Switch 2 era dyn lock
      slot.set(parseHex('00 00 00 04'), 131 * 4);
      const { pwd, pack } = deriveNtag215Password(uidBytes);
      slot.set(pwd, 133 * 4);
      slot.set(pack, 134 * 4);
      slot.fill(0xFF, 540, 572); // blank padding
      return slot;
    };
    const slot0 = makeSlot(parseHex('04 11 22 33 44 55 66'), '1F 03 01 04', '00 01 1C 02'); // My Mario (0x1C), Wooden Block (0x04)
    const slot1 = makeSlot(parseHex('04 AA BB CC DD EE 01'), '00 00 00 03', '00 02 FF 02'); // Super Nintendo World (0xFF), Band (0x03)
    const bundleBytes = concatBytes(slot0, slot1);

    assert.deepEqual(detectMultiTagBundle(bundleBytes), { slotSize: 572, slotCount: 2 });
    assert.throws(() => importRawBinary(bundleBytes, 'pack.bin'), /Multi-tag Amiibo bundle/i);

    const unpacked = unpackAmiiboBundle(bundleBytes, 'pack.bin');
    assert.equal(unpacked.length, 2);
    assert.equal(unpacked[0].bundle_source.slot_index, 0);
    assert.equal(unpacked[0].signature_status, 'blank_padding');
    assert.equal(unpacked[0].signature_verified, null);
    assert.equal(unpacked[0].proprietary_tag.amiibo.series_name, 'My Mario (Tsumiki)');
    assert.equal(unpacked[0].proprietary_tag.amiibo.figure_type_name, 'Wooden Block (Tsumiki)');
    assert.equal(unpacked[0].proprietary_tag.amiibo.game_series, 0x1F0);
    assert.equal(unpacked[0].proprietary_tag.amiibo.character_id, 0x1F03);
    assert.equal(unpacked[0].proprietary_tag.amiibo.character_sub_id, 0x03);
    assert.equal(unpacked[0].proprietary_tag.amiibo.variant, 0x01);
    assert.equal(unpacked[0].credentials.pwd_status, 'matches_derived');
    assert.equal(unpacked[1].proprietary_tag.amiibo.series_name, 'Super Nintendo World');
  });

  it('extracts NT3H I2C Block-0 UIDs, flags corrupt BCCs, gates NDEF/hidden data on 0xE1 CC, and fixes I2C 2K regions/entropy', () => {
    // 1. NT3H2211 Block-0 header (UID directly in bytes 0..6, SAK 0x00 at byte 7, ATQA 44 00 at bytes 8..9)
    const kar = new Uint8Array(2048);
    kar.set(parseHex('04 2A 35 2A AB 1F 90 00 44 00 0F E0 F1 10 FF EE'), 0);
    for (let i = 16; i < 145 * 4; i++) kar[i] = (i * 73 + 19) & 0xFF; // high-entropy active payload
    kar.set(parseHex('1F 03 01 00'), 21 * 4);
    kar.set(parseHex('04 C4 1E 03'), 22 * 4);
    kar.set(parseHex('01 00 FF 00'), 226 * 4);
    kar.set(parseHex('00 00 00 04'), 227 * 4);
    kar.set(parseHex('01 00 F8 48'), 232 * 4);
    kar.set(parseHex('08 01 00 00'), 233 * 4);
    kar.set(parseHex('02 00 71 B8'), 240 * 4);
    const impKar = importRawBinary(kar, 'kirby_i2c.bin');
    assert.equal(impKar.header_layout, 'nt3h_i2c_block0');
    assert.equal(impKar.uid_compact, '042A352AAB1F90');
    assert.equal(impKar.used_bytes, 0);
    assert.equal(impKar.hidden_data.detected, false);
    assert.equal(impKar.pages[232].region, 'registers');
    assert.equal(impKar.pages[240].region, 'sram');
    assert.ok(impKar.proprietary_tag.binary.shannonEntropy >= 6.5);
    assert.equal(impKar.proprietary_tag.binary.asciiStrings.length, 0);

    // 2. Corrupt BCC1 + non-NXP mfr byte (like Pikmin.bin)
    const badHdr = new Uint8Array(540);
    badHdr.set(parseHex('64 24 93 5B 2F DB F7 3E 58 48 0F E0 F1 10 FF EE'), 0);
    badHdr.set(parseHex('03 05 FE 11 22 33 44 55'), 16); // incidental 0x03/0xFE inside Amiibo payload
    const parsedBad = parseType2Header(badHdr);
    assert.equal(parsedBad.headerLayout, 'corrupt_bcc');
    assert.ok(parsedBad.warnings.some((w) => w.includes('BCC1')));
    assert.ok(parsedBad.warnings.some((w) => w.includes('0x64')));
    const impBad = importRawBinary(badHdr, 'pikmin_bad_bcc.bin');
    assert.equal(impBad.header_layout, 'corrupt_bcc');
    assert.equal(impBad.used_bytes, 0);
    assert.equal(impBad.hidden_data.detected, false);
  });

  it('encrypts, decrypts, verifies, re-keys, and gates uninitialized Amiibo metadata in amiibo_crypto.js', () => {
    // Build synthetic 160B test keyset (zero copyrighted keys)
    const key160 = new Uint8Array(160);
    for (let i = 0; i < 16; i++) { key160[i] = 0x10 + i; key160[80 + i] = 0x90 + i; }
    key160.set(new TextEncoder().encode('unfixed infos'), 0x10);
    key160[0x1F] = 14;
    key160.set(new TextEncoder().encode('locked secret'), 80 + 0x10);
    key160[80 + 0x1F] = 16;
    for (let i = 0; i < 32; i++) { key160[0x30 + i] = (i * 7 + 3) & 0xFF; key160[80 + 0x30 + i] = (i * 11 + 5) & 0xFF; }

    const keys = loadAmiiboKeys(key160);
    assert.equal(keys.swapped, false);
    // Swapped order auto-detection
    const swappedKeys = loadAmiiboKeys(key160.slice(80, 160), key160.slice(0, 80));
    assert.equal(swappedKeys.swapped, true);
    assert.equal(swappedKeys.fingerprintSha256, keys.fingerprintSha256);

    // 1. Factory-uninitialized tag with random non-zero bytes (writeCounter=0) must NOT parse garbage nicknames/AppIDs
    const uidA = parseHex('04 12 34 56 78 9A BC');
    const { bcc0, bcc1 } = computeBcc(uidA);
    const plainUninit = new Uint8Array(540);
    plainUninit[0x000] = bcc1;
    plainUninit.set([0x48, 0x0F, 0xE0, 0xF1, 0x10, 0xFF, 0xEE], 0x001);
    plainUninit[0x028] = 0xA5;
    plainUninit[0x02C] = 0x92; // random garbage byte in flags when writeCounter === 0
    for (let i = 0x038; i < 0x1B4; i++) plainUninit[i] = (i * 37 + 13) & 0xFF;
    plainUninit.set([uidA[0], uidA[1], uidA[2], bcc0, uidA[3], uidA[4], uidA[5], uidA[6]], 0x1D4);
    plainUninit.set(parseHex('02 82 00 01 01 D6 05 02'), 0x1DC);

    const encUninit = encryptAmiibo(plainUninit, keys);
    const decUninit = decryptAmiibo(encUninit.tag540, keys);
    assert.equal(decUninit.verified, true);
    assert.equal(decUninit.parsed.usageState, 'factory_uninitialized');
    assert.equal(decUninit.parsed.isInitialized, false);
    assert.equal(decUninit.parsed.hasAppData, false);
    assert.equal(decUninit.parsed.nickname, '');
    assert.equal(decUninit.parsed.appIdHex, '');

    // 2. App-data-only tag (flags=0x20, writeCounter=1, App ID 0x00188B00 Mario Sports Superstars)
    const plainAppOnly = plainUninit.slice();
    plainAppOnly[0x02A] = 1; // writeCounter = 1
    plainAppOnly[0x02C] = 0x20; // hasAppData only, no owner/Mii
    plainAppOnly.set(parseHex('00 18 8B 00'), 0x0B6);
    const parsedAppOnly = parseDecryptedAmiibo(plainAppOnly);
    assert.equal(parsedAppOnly.usageState, 'app_data_no_owner');
    assert.equal(parsedAppOnly.nickname, '');
    assert.equal(parsedAppOnly.appIdHex, '00188B00');
    assert.equal(parsedAppOnly.appName, 'Mario Sports Superstars');
    assert.equal(AMIIBO_APP_NAMES['00188B00'], 'Mario Sports Superstars');

    // 3. Re-key to a new UID and verify tamper detection
    const uidB = parseHex('04 FE DC BA 98 76 54');
    const rekeyed = rekeyAmiiboUid(encUninit.tag540, uidB, keys);
    const verRekeyed = verifyAmiibo(rekeyed.tag540, keys);
    assert.equal(verRekeyed.verified, true);
    assert.equal(verRekeyed.uidHex, '04 FE DC BA 98 76 54');
    assert.equal(verRekeyed.passwordMatchesDerived, true);

    const tampered = rekeyed.tag540.slice();
    tampered[0x0B0] ^= 0x01;
    assert.equal(verifyAmiibo(tampered, keys).verified, false);
  });
});

describe('Suite 24: Extensible Key Vault, Browser Persistence & Automatic Tag Decryption Framework', () => {
  const makeMockStorage = () => {
    const map = new Map();
    return {
      getItem: (k) => (map.has(k) ? map.get(k) : null),
      setItem: (k, v) => { map.set(k, String(v)); },
      removeItem: (k) => { map.delete(k); },
    };
  };

  const makeSyntheticRetailKey160 = () => {
    const key160 = new Uint8Array(160);
    for (let i = 0; i < 16; i++) { key160[i] = 0x21 + i; key160[80 + i] = 0xA1 + i; }
    key160.set(new TextEncoder().encode('unfixed infos'), 0x10);
    key160[0x1F] = 14;
    key160.set(new TextEncoder().encode('locked secret'), 80 + 0x10);
    key160[80 + 0x1F] = 16;
    for (let i = 0; i < 32; i++) { key160[0x30 + i] = (i * 5 + 9) & 0xFF; key160[80 + 0x30 + i] = (i * 13 + 7) & 0xFF; }
    return key160;
  };

  it('persists uploaded Amiibo keys in browser storage, merges split 80B halves, and auto-decrypts loaded tags across sessions', () => {
    const storage = makeMockStorage();
    const key160 = makeSyntheticRetailKey160();
    const unfixed80 = key160.slice(0, 80);
    const locked80 = key160.slice(80, 160);

    // 1. Two-step split key upload (locked-secret first, then unfixed-info)
    const vault1 = createKeyVault({ storage });
    const partial = vault1.importKeyFile(locked80, 'locked-secret.bin');
    assert.equal(partial.complete, false);
    assert.equal(vault1.listEntries().length, 1);

    const completed = vault1.importKeyFile(unfixed80, 'unfixed-info.bin');
    assert.equal(completed.complete, true);
    assert.equal(completed.filenames.length, 2);
    assert.ok(storage.getItem(KEY_VAULT_STORAGE_KEY));

    // 2. Simulate a brand-new browser session loading from the same localStorage
    const vault2 = createKeyVault({ storage });
    const restored = vault2.listEntries();
    assert.equal(restored.length, 1);
    assert.equal(restored[0].complete, true);
    assert.equal(restored[0].fingerprintSha256, completed.fingerprintSha256);

    // 3. Build an encrypted active-save Amiibo dump (flags=0x30, writeCounter=4, App 0x00188B00, Nickname="Mario")
    const uid = parseHex('04 33 44 55 66 77 88');
    const { bcc0, bcc1 } = computeBcc(uid);
    const plain = new Uint8Array(540);
    plain[0x000] = bcc1;
    plain.set([0x48, 0x0F, 0xE0, 0xF1, 0x10, 0xFF, 0xEE], 0x001);
    plain[0x028] = 0xA5;
    plain[0x02A] = 4; // writeCounter = 4
    plain[0x02C] = 0x30; // isInitialized | hasAppData
    // UTF-16BE nickname "Mario" at 0x038
    const nick = 'Mario';
    for (let i = 0; i < nick.length; i++) {
      plain[0x038 + i * 2] = 0x00;
      plain[0x038 + i * 2 + 1] = nick.charCodeAt(i);
    }
    // UTF-16LE Mii name "Adam" at 0x066
    const mii = 'Adam';
    for (let i = 0; i < mii.length; i++) {
      plain[0x066 + i * 2] = mii.charCodeAt(i);
      plain[0x066 + i * 2 + 1] = 0x00;
    }
    plain.set(parseHex('00 18 8B 00'), 0x0B6); // Mario Sports Superstars
    plain[0x0DC] = 0x42; // non-zero app save byte
    plain.set([uid[0], uid[1], uid[2], bcc0, uid[3], uid[4], uid[5], uid[6]], 0x1D4);
    plain.set(parseHex('00 00 00 00 00 01 01 02'), 0x1DC);

    const enc = encryptAmiibo(plain, key160);
    const tag = importRawBinary(enc.tag540, 'mario_save.bin');
    const dec = vault2.applyToTag(tag);
    assert.ok(dec);
    assert.equal(dec.status, 'verified');
    assert.equal(dec.verified, true);
    assert.equal(dec.parsed.usageState, 'active_game_save');
    assert.equal(dec.parsed.nickname, 'Mario');
    assert.equal(dec.parsed.miiName, 'Adam');
    assert.equal(dec.parsed.appName, 'Mario Sports Superstars');
    assert.equal(dec.plain_pages.length, 135);
    assert.ok(dec.plain_ntag_hex.length > 0);
    assert.equal(tag.decrypted_data.status, 'verified');

    // 4. Clearing vault removes persistence and clears decrypted_data on re-apply
    vault2.clear();
    assert.equal(vault2.listEntries().length, 0);
    assert.equal(storage.getItem(KEY_VAULT_STORAGE_KEY), null);
    vault2.applyToTag(tag);
    assert.equal(tag.decrypted_data, null);
  });

  it('supports registering custom key providers via registerKeyProvider()', () => {
    const storage = makeMockStorage();
    const initialCount = getKeyProviders().length;
    registerKeyProvider({
      id: 'test_custom_provider',
      label: 'Test Custom Key Provider',
      acceptHint: 'TESTKEY header',
      canParse: (b) => b.length === 16 && b[0] === 0x54 && b[1] === 0x4B, // 'TK'
      importFile: (b, filename) => ({
        id: 'test_custom_provider',
        provider: 'test_custom_provider',
        label: 'Test Custom Key Provider',
        complete: true,
        filenames: [filename],
        fingerprintSha256: 'deadbeef',
        warnings: [],
        loadedAt: new Date().toISOString(),
      }),
      canApply: (tag) => tag.chip === 'CustomTestChip',
      applyToTag: (_tag, entry) => ({
        provider: entry.provider,
        provider_label: entry.label,
        status: 'verified',
        verified: true,
        summary: 'Custom provider applied',
        details: [['Mode', 'Custom']],
        plain_pages: [],
        plain_ntag_hex: '',
      }),
    });
    assert.equal(getKeyProviders().length, initialCount + 1);
    const vault = createKeyVault({ storage });
    const k = new Uint8Array(16);
    k[0] = 0x54; k[1] = 0x4B;
    vault.importKeyFile(k, 'custom.key');
    const fakeTag = { chip: 'CustomTestChip' };
    const out = vault.applyToTag(fakeTag);
    assert.equal(out.provider, 'test_custom_provider');
    assert.equal(out.verified, true);
  });

  it('Multi-key-per-provider: stores distinct keysets side-by-side and auto-selects HMAC-verified match', () => {
    const storage = makeMockStorage();
    const rightKey = makeSyntheticRetailKey160();
    const wrongKey = new Uint8Array(rightKey);
    wrongKey[0] ^= 0xFF;
    wrongKey[80] ^= 0xFF;

    // Build a synthetic encrypted Amiibo tag (internal plaintext layout) encrypted with rightKey
    const plain = new Uint8Array(540);
    const uid = parseHex('04 33 44 55 66 77 80');
    const { bcc0, bcc1 } = computeBcc(uid);
    plain[0x000] = bcc1;
    plain.set([0x48, 0x0F, 0xE0, 0xF1, 0x10, 0xFF, 0xEE], 0x001);
    plain[0x028] = 0xA5;
    plain[0x02A] = 3;
    plain[0x02C] = 0x10;
    plain.set([uid[0], uid[1], uid[2], bcc0, uid[3], uid[4], uid[5], uid[6]], 0x1D4);
    plain.set(parseHex('01 00 00 00 00 00 00 02'), 0x1DC);
    const enc = encryptAmiibo(plain, rightKey);
    const tag = importRawBinary(enc.tag540, 'multi_key_test.bin');

    const vault = createKeyVault({ storage });
    const entryWrong = vault.importKeyFile(wrongKey, 'key_dev.bin');
    const entryRight = vault.importKeyFile(rightKey, 'key_retail.bin');
    assert.notEqual(entryWrong.id, entryRight.id);
    assert.equal(vault.listEntries().length, 2);

    // Re-uploading the exact same keyset deduplicates rather than creating a 3rd entry
    vault.importKeyFile(rightKey, 'key_retail.bin');
    assert.equal(vault.listEntries().length, 2);

    // Reload from persisted localStorage and auto-apply: skips wrongKey, verifies with rightKey
    const vault2 = createKeyVault({ storage });
    assert.equal(vault2.listEntries().length, 2);
    const applied = vault2.applyToTag(tag);
    assert.ok(applied);
    assert.equal(applied.verified, true);
    assert.equal(applied.matched_key_id, entryRight.id);
    assert.equal(applied.attempted_keys, 2);

    // Non-Amiibo tag is pre-filtered out and never triggers decryption
    const plainNdefTag = { chip: 'NTAG215', proprietary_tag: null };
    assert.equal(vault2.applyToTag(plainNdefTag), null);
    assert.equal(plainNdefTag.decrypted_data, null);
  });
});

// =============================================================================
// Suite 25: 3D Printer Filament Spool NFC/RFID Support (Bambu Lab, OpenSpool,
//           OpenTag3D, Anycubic ACE Pro, Creality CFS, OpenPrintTag)
// =============================================================================
describe('Suite 25: 3D Printer Filament Spool NFC/RFID Codec (Read & Write)', () => {
  it('derives deterministic Bambu Lab HKDF-SHA256 Sector Keys and round-trips a 1024B MIFARE Classic 1K spool dump', () => {
    const k1 = deriveBambuKeys('75066B1D');
    assert.equal(k1.uidHex, '75066B1D');
    assert.equal(k1.keysA.length, 16);
    assert.equal(k1.keysB.length, 16);
    assert.ok(k1.keysA.every((k) => /^[0-9A-F]{12}$/.test(k)));
    assert.notEqual(k1.keysA[0], k1.keysA[1]);

    const enc = encodeBambuTag({
      material: 'PLA',
      detailed_material: 'PLA Matte',
      color_hex: '#1E88E5',
      secondary_color_hex: '#FFCA28',
      spool_weight_g: 1000,
      diameter_mm: 1.75,
      drying_temp_c: 45,
      drying_time_h: 8,
      bed_temp_c: 55,
      min_temp_c: 190,
      max_temp_c: 230,
      nozzle_diameter_mm: 0.4,
      spool_width_mm: 66.25,
      filament_length_m: 330,
      material_id: 'GFA01',
      variant_id: 'A01-B0',
    }, '75066B1D');
    assert.equal(enc.bytes.length, 1024);

    // Populate synthetic non-zero RSA signature bytes in Sector 10-15 to test detection
    for (let i = 40 * 16; i < 42 * 16; i++) enc.bytes[i] = (i * 7 + 3) & 0xFF;
    const tag = importRawBinary(enc.bytes, 'bambu_pla_matte.bin');
    assert.ok(tag.filament_tag);
    assert.equal(tag.filament_tag.format, 'bambu_lab');
    assert.equal(tag.filament_tag.material, 'PLA');
    assert.equal(tag.filament_tag.detailed_material, 'PLA Matte');
    assert.equal(tag.filament_tag.color_hex, '#1E88E5');
    assert.equal(tag.filament_tag.secondary_color_hex, '#FFCA28');
    assert.equal(tag.filament_tag.spool_weight_g, 1000);
    assert.equal(tag.filament_tag.diameter_mm, 1.75);
    assert.equal(tag.filament_tag.min_temp_c, 190);
    assert.equal(tag.filament_tag.max_temp_c, 230);
    assert.equal(tag.filament_tag.bed_temp_c, 55);
    assert.equal(tag.filament_tag.drying_temp_c, 45);
    assert.equal(tag.filament_tag.drying_time_h, 8);
    assert.equal(tag.filament_tag.filament_length_m, 330);
    assert.equal(tag.filament_tag.spool_width_mm, 66.25);
    assert.equal(tag.filament_tag.rsa_signature_present, true);
    assert.equal(tag.proprietary_tag, null);
  });

  it('round-trips OpenSpool (NDEF JSON) and OpenTag3D (NDEF binary) and detects OpenPrintTag', () => {
    const osRec = encodeOpenSpoolNdefRecord({
      brand: 'Polymaker',
      material: 'PETG',
      detailed_material: 'PETG HF',
      color_hex: '#00AA55',
      min_temp_c: 230,
      max_temp_c: 260,
      bed_temp_c: 70,
      spool_weight_g: 1000,
    });
    const osDecoded = decodeRecords(encodeRecords([osRec]));
    const osTag = detectFilamentTag({ records: osDecoded });
    assert.ok(osTag);
    assert.equal(osTag.format, 'openspool');
    assert.equal(osTag.brand, 'Polymaker');
    assert.equal(osTag.material, 'PETG');
    assert.equal(osTag.color_hex, '#00AA55');
    assert.equal(osTag.min_temp_c, 230);
    assert.equal(osTag.max_temp_c, 260);

    const otRec = encodeOpenTag3DNdefRecord({
      brand: 'Prusament',
      material: 'ASA',
      modifier: 'CF',
      color_name: 'Galaxy Black',
      color_hex: '#222226',
      min_temp_c: 245,
      max_temp_c: 270,
      target_temp_c: 260,
      bed_temp_c: 100,
      drying_temp_c: 80,
      drying_time_h: 8,
      diameter_mm: 1.75,
      nozzle_diameter_mm: 0.4,
      density_g_cm3: 1.07,
      spool_weight_g: 850,
      filament_length_m: 310,
      sku: 'PRU-ASA-01',
    });
    const otDecoded = decodeRecords(encodeRecords([otRec]));
    const otTag = detectFilamentTag({ records: otDecoded });
    assert.ok(otTag);
    assert.equal(otTag.format, 'opentag3d');
    assert.equal(otTag.brand, 'Prusament');
    assert.equal(otTag.material, 'ASA');
    assert.equal(otTag.color_name, 'Galaxy Black');
    assert.equal(otTag.color_hex, '#222226');
    assert.equal(otTag.min_temp_c, 245);
    assert.equal(otTag.max_temp_c, 270);
    assert.equal(otTag.bed_temp_c, 100);
    assert.equal(otTag.spool_weight_g, 850);
    assert.equal(otTag.sku, 'PRU-ASA-01');

    const optTag = detectFilamentTag({
      records: [{ kind: 'mime', mime: 'application/vnd.openprinttag', data_hex: 'A2 01 69 50 72 75 73 61 6D 65 6E 74 02 63 50 4C 41' }],
    });
    assert.ok(optTag);
    assert.equal(optTag.format, 'openprinttag');
  });

  it('round-trips Anycubic ACE Pro (Type 2 Pages 4-31) and Creality CFS (MIFARE Classic Sector 1)', () => {
    const ace = encodeAnycubicAcePages({
      brand: 'AC',
      material: 'PETG',
      sku: 'AHPETG-202',
      color_hex: '#D32F2F',
      min_temp_c: 230,
      max_temp_c: 255,
      bed_min_temp_c: 70,
      bed_max_temp_c: 80,
      diameter_mm: 1.75,
      filament_length_m: 330,
      spool_weight_g: 1000,
    });
    assert.equal(ace.pages.length, 28);
    const aceTag = importRawBinary(ace.bytes, 'anycubic_petg.bin');
    assert.ok(aceTag.filament_tag);
    assert.equal(aceTag.filament_tag.format, 'anycubic_ace');
    assert.equal(aceTag.filament_tag.brand, 'AC');
    assert.equal(aceTag.filament_tag.material, 'PETG');
    assert.equal(aceTag.filament_tag.sku, 'AHPETG-202');
    assert.equal(aceTag.filament_tag.color_hex, '#D32F2F');
    assert.equal(aceTag.filament_tag.min_temp_c, 230);
    assert.equal(aceTag.filament_tag.max_temp_c, 255);
    assert.equal(aceTag.filament_tag.bed_min_temp_c, 70);
    assert.equal(aceTag.filament_tag.bed_max_temp_c, 80);
    assert.equal(aceTag.filament_tag.spool_weight_g, 1000);
    assert.equal(aceTag.proprietary_tag, null);

    const cfs = encodeCrealityCfsBlocks({
      creality_code: '100001',
      color_hex: '#0055FF',
      filament_length_m: 330,
      serial: '000042',
    });
    assert.equal(cfs.blocks.length, 3);
    const cfsTag = importRawBinary(cfs.bytes, 'creality_cfs_pla.bin');
    assert.ok(cfsTag.filament_tag);
    assert.equal(cfsTag.proprietary_tag, null);
    assert.equal(cfsTag.filament_tag.format, 'creality_cfs');
    assert.equal(cfsTag.filament_tag.material, 'PLA');
    assert.equal(cfsTag.filament_tag.detailed_material, 'Hyper PLA');
    assert.equal(cfsTag.filament_tag.color_hex, '#0055FF');
    assert.equal(cfsTag.filament_tag.filament_length_m, 330);
    assert.equal(cfsTag.filament_tag.serial, '000042');
  });

  it('writes and reads back Anycubic ACE Pro pages live on MockPN532Transport NTAG215 and guards MIFARE-only writes cleanly', async () => {
    const mock = new MockPN532Transport();
    const drv = new PN532Driver();
    await drv.connect(mock);
    const tm = new TagManager(drv);

    const ace = encodeAnycubicAcePages({
      brand: 'AC',
      material: 'PLA',
      sku: 'AHPLA-101',
      color_hex: '#FF5500',
      min_temp_c: 190,
      max_temp_c: 230,
      bed_min_temp_c: 55,
      bed_max_temp_c: 65,
      diameter_mm: 1.75,
      filament_length_m: 330,
      spool_weight_g: 1000,
    });
    const wRes = await tm.writeRawType2Pages(ace.pages, { verify: true });
    assert.equal(wRes.verified, true);
    assert.equal(wRes.pages_written, 28);

    const readBack = await tm.readTag({ timeoutMs: 2000 });
    assert.ok(readBack.filament_tag);
    assert.equal(readBack.filament_tag.format, 'anycubic_ace');
    assert.equal(readBack.filament_tag.color_hex, '#FF5500');
    assert.equal(readBack.filament_tag.material, 'PLA');

    // MIFARE-only write against simulated NTAG215 fails cleanly with descriptive SAK message (no TypeError)
    const cfs = encodeCrealityCfsBlocks({ creality_code: '100001', color_hex: '#0055FF', filament_length_m: 330 });
    await assert.rejects(
      () => tm.writeMifareBlocks(cfs.blocks, { keyHex: 'FFFFFFFFFFFF', useBambuDerivedFallback: false }),
      /Expected MIFARE Classic 1K\/4K tag \(got SAK=0x00\)/
    );
  });

  it('provides complete RECORD_DOCS (all 32 types) and Memory Explorer byte docs for filament tags', async () => {
    const { RECORD_DOCS } = await import('../js/ndefdocs.js');
    const { describeType2Byte, describeMifareClassicByte } = await import('../js/memdocs.js');
    assert.equal(Object.keys(RECORD_DOCS).length, 32);
    for (const [kind, doc] of Object.entries(RECORD_DOCS)) {
      assert.ok(doc && typeof doc.summary === 'string' && doc.summary.length > 25, `Missing summary for ${kind}`);
      assert.ok(doc.fields && Object.keys(doc.fields).length >= 1, `Missing fields for ${kind}`);
      for (const [fKey, fTip] of Object.entries(doc.fields)) {
        assert.ok(typeof fTip === 'string' && fTip.length > 15, `Short field tip for ${kind}.${fKey}`);
      }
    }
    const requiredFields = [
      'format', 'preset', 'brand', 'material', 'detailed_material', 'color_hex',
      'min_temp_c', 'max_temp_c', 'bed_temp_c', 'drying_temp_c', 'drying_time_h',
      'spool_weight_g', 'filament_length_m', 'diameter_mm', 'nozzle_diameter_mm',
      'color_name', 'sku', 'material_id', 'variant_id', 'creality_code', 'mifare_key_hex',
    ];
    for (const field of requiredFields) {
      assert.ok(RECORD_DOCS.filament.fields[field], `Missing RECORD_DOCS.filament.fields.${field}`);
    }

    // Memory Explorer byte-level inspection for Anycubic ACE Pro, Bambu Lab RFID, and Creality CFS
    const ace = encodeAnycubicAcePages({ brand: 'Anycubic', material: 'PLA', sku: 'AHPLA-101', color_hex: '#FF5500', min_temp_c: 190, max_temp_c: 230, spool_weight_g: 1000 });
    const aceTag = importRawBinary(ace.bytes, 'ace.bin');
    const aceP20 = describeType2Byte(aceTag, 20, 3);
    assert.ok(aceP20.title.includes('Anycubic ACE Pro Filament Color'));
    assert.ok(aceP20.byteDesc.includes('#FF5500'));

    const bambu = encodeBambuTag({ material: 'PLA', detailed_material: 'PLA Basic', color_hex: '#00AE42', spool_weight_g: 1000, min_temp_c: 190, max_temp_c: 230 }, '11223344');
    const bambuTag = importRawBinary(bambu.bytes, 'bambu.mfd');
    const bambuB5 = describeMifareClassicByte(bambuTag, 1, 5, 4);
    assert.ok(bambuB5.title.includes('Bambu Lab RGBA Color'));
    assert.ok(bambuB5.byteDesc.includes('1000 g'));

    const cfs = encodeCrealityCfsBlocks({ creality_code: '100001', color_hex: '#0055FF', filament_length_m: 330 });
    const cfsTag = importRawBinary(cfs.bytes, 'cfs.mfd');
    const cfsB5 = describeMifareClassicByte(cfsTag, 1, 5, 2);
    assert.ok(cfsB5.title.includes('Creality CFS 48-Byte ASCII'));
    assert.ok(cfsB5.byteDesc.includes('#0055FF'));
  });

  it('inspects OpenTag3D, OpenSpool, OpenPrintTag, Amiibo (with Key Vault decryption), Topaz 512, LEGO, Skylanders & Infinity in Memory Explorer', async () => {
    const { describeType2Byte, describeMifareClassicByte, describeType2PageRole, describeMifareBlockRole } = await import('../js/memdocs.js');
    const { createKeyVault } = await import('../js/key_vault.js');
    const { encryptAmiibo } = await import('../js/amiibo_crypto.js');

    // 1. OpenTag3D binary NDEF on NTAG215: verify TLV, NDEF header bits, and exact binary offsets (+0x00, +0x3C, +0x90)
    const otRec = encodeOpenTag3DNdefRecord({
      brand: 'Prusament', material: 'ASA', modifier: 'CF', color_name: 'Galaxy Black',
      color_hex: '#123456', min_temp_c: 245, max_temp_c: 270, target_temp_c: 260,
      bed_temp_c: 105, spool_weight_g: 850, diameter_mm: 1.75,
    });
    const otTlv = wrapNdefTlv(encodeRecords([otRec]));
    const otNtag = new Uint8Array(540);
    otNtag.set([0x04, 0x11, 0x22, 0x88 ^ 0x04 ^ 0x11 ^ 0x22, 0x33, 0x44, 0x55, 0x66, 0x33 ^ 0x44 ^ 0x55 ^ 0x66, 0x48, 0x00, 0x00, 0xE1, 0x10, 0x3E, 0x00], 0);
    otNtag.set(otTlv, 16);
    const otTag = importRawBinary(otNtag, 'opentag3d_asa.bin');
    assert.equal(otTag.filament_tag.format, 'opentag3d');
    assert.equal(describeType2PageRole(otTag, 10, 'user'), 'user · OpenTag3D');
    // Page 4 byte 0 = TLV 0x03; Page 4 byte 2 = NDEF Record Header (8 bit rows)
    assert.ok(describeType2Byte(otTag, 4, 0).title.includes('NDEF Message TLV'));
    const otHdr = describeType2Byte(otTag, 4, 2);
    assert.equal(otHdr.bits.length, 6); // MB, ME, CF, SR, IL, TNF
    // Locate payload start (TLV 2B + NDEF hdr 3B + 'application/opentag3d' 21B = userOffset 26 -> Page 10 byte 2 = +0x00)
    const otVer = describeType2Byte(otTag, 10, 2);
    assert.ok(otVer.byteName.includes('+0x00'));
    assert.ok(otVer.byteDesc.includes('v1.000'));
    // Target print temp at payload +0x90 -> userOffset 26 + 144 = 170 -> Page 4 + 42 = Page 46, byte 2
    const otTemp = describeType2Byte(otTag, 46, 2);
    assert.ok(otTemp.byteName.includes('+0x90'));
    assert.ok(otTemp.byteDesc.includes('260 C'));

    // 2. OpenSpool JSON NDEF on NTAG215: resolves exact JSON field key at byte offset
    const osRec = encodeOpenSpoolNdefRecord({ brand: 'Polymaker', material: 'PETG', color_hex: '#00AA55', min_temp_c: 230, max_temp_c: 255 });
    const osNtag = new Uint8Array(540);
    osNtag.set([0x04, 0x11, 0x22, 0x88 ^ 0x04 ^ 0x11 ^ 0x22, 0x33, 0x44, 0x55, 0x66, 0x33 ^ 0x44 ^ 0x55 ^ 0x66, 0x48, 0x00, 0x00, 0xE1, 0x10, 0x3E, 0x00], 0);
    osNtag.set(wrapNdefTlv(encodeRecords([osRec])), 16);
    const osTag = importRawBinary(osNtag, 'openspool.bin');
    assert.equal(describeType2PageRole(osTag, 10, 'user'), 'user · OpenSpool');
    const osByte = describeType2Byte(osTag, 12, 0);
    assert.ok(osByte.title.includes('OpenSpool NDEF JSON Payload'));

    // 3. OpenPrintTag CBOR NDEF on NTAG215
    const optRec = { kind: 'mime', mime_type: 'application/vnd.openprinttag', payload: 'A2 01 69 50 72 75 73 61 6D 65 6E 74 02 63 50 4C 41', as_hex: true };
    const optNtag = new Uint8Array(540);
    optNtag.set([0x04, 0x11, 0x22, 0x88 ^ 0x04 ^ 0x11 ^ 0x22, 0x33, 0x44, 0x55, 0x66, 0x33 ^ 0x44 ^ 0x55 ^ 0x66, 0x48, 0x00, 0x00, 0xE1, 0x10, 0x3E, 0x00], 0);
    optNtag.set(wrapNdefTlv(encodeRecords([optRec])), 16);
    const optTag = importRawBinary(optNtag, 'openprinttag.bin');
    assert.equal(describeType2PageRole(optTag, 13, 'user'), 'user · OpenPrintTag');
    // TLV (2B) + NDEF hdr (3B) + 'application/vnd.openprinttag' (28B) = userOffset 33 -> Page 4 + 8 = Page 12 byte 1
    const optCbor = describeType2Byte(optTag, 12, 1);
    assert.ok(optCbor.title.includes('OpenPrintTag CBOR Payload'));
    assert.ok(optCbor.byteDesc.includes('Root CBOR Map'));

    // 4. Amiibo full page map + live Key Vault decrypted plaintext overlay & viewPlaintext toggle
    const synthKey = new Uint8Array(160);
    for (let i = 0; i < 16; i++) { synthKey[i] = 0x21 + i; synthKey[80 + i] = 0xA1 + i; }
    synthKey.set(new TextEncoder().encode('unfixed infos'), 0x10);
    synthKey[0x1F] = 14;
    synthKey.set(new TextEncoder().encode('locked secret'), 80 + 0x10);
    synthKey[80 + 0x1F] = 16;
    for (let i = 0; i < 32; i++) { synthKey[0x30 + i] = (i * 5 + 9) & 0xFF; synthKey[80 + 0x30 + i] = (i * 13 + 7) & 0xFF; }

    const plainIntl = new Uint8Array(540);
    // UID in internal 0x1D4..0x1DB
    plainIntl.set([0x04, 0xAA, 0xBB, 0x88 ^ 0x04 ^ 0xAA ^ 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], 0x1D4);
    plainIntl[0x000] = 0xCC ^ 0xDD ^ 0xEE ^ 0xFF; // BCC1
    plainIntl.set([0x48, 0x0F, 0xE0, 0xF1, 0x10, 0xFF, 0xEE], 0x001);
    plainIntl[0x028] = 0xA5;
    plainIntl[0x029] = 0x00; plainIntl[0x02A] = 0x07; // Write counter = 7
    plainIntl[0x02C] = 0x30; // Owner + AppData initialized
    // Nickname 'Link' in UTF-16BE at 0x038
    plainIntl.set([0x00, 0x4C, 0x00, 0x69, 0x00, 0x6E, 0x00, 0x6B], 0x038);
    // App ID 0x101C9400 (Breath of the Wild) at 0x0B6..0x0B9
    plainIntl.set([0x10, 0x1C, 0x94, 0x00], 0x0B6);
    // Amiibo ID at 0x1DC..0x1E3 (Zelda Figure, Format 0x02)
    plainIntl.set([0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x09, 0x02], 0x1DC);

    const encAmi = encryptAmiibo(plainIntl, synthKey, null, { ensureStandardLocks: true });
    const amiTag = importRawBinary(encAmi.tag540, 'link_botw.bin');
    // Without Key Vault: plaintext Write Counter (#7), Tag HMAC, Keygen Salt, Data HMAC, and UID-derived PWD still decode!
    assert.ok(describeType2Byte(amiTag, 4, 2).byteDesc.includes('7'));
    assert.ok(describeType2Byte(amiTag, 14, 0).title.includes('Tag HMAC-SHA256'));
    assert.ok(describeType2Byte(amiTag, 25, 0).title.includes('Keygen Salt'));
    assert.ok(describeType2Byte(amiTag, 33, 0).title.includes('Data HMAC-SHA256'));
    assert.ok(describeType2Byte(amiTag, 133, 0).pageDesc.includes(encAmi.password.pwdHex));

    // Apply Key Vault: encrypted pages now reveal decrypted Flags bitfield, Nickname "Link", and "Breath of the Wild"!
    const kv = createKeyVault({ storage: { getItem: () => null, setItem: () => {}, removeItem: () => {} } });
    kv.importKeyFile(synthKey, 'key_retail.bin');
    amiTag.decrypted_data = kv.applyToTag(amiTag);
    assert.equal(amiTag.decrypted_data.verified, true);
    const p5Flags = describeType2Byte(amiTag, 5, 0);
    assert.ok(p5Flags.byteDesc.includes('0x30'));
    assert.equal(p5Flags.bits.length, 3);
    assert.ok(describeType2Byte(amiTag, 8, 1, { viewPlaintext: true }).byteDesc.includes('Link'));
    assert.equal(describeType2Byte(amiTag, 8, 1, { viewPlaintext: true }).hex, '0x4C');
    assert.ok(describeType2Byte(amiTag, 67, 0).byteDesc.includes('Breath of the Wild'));

    // 5. Type 1 Topaz 512 (Pokemon Rumble U) Memory Explorer
    const topazBuf = new Uint8Array(512);
    topazBuf.set([0x12, 0x4C, 0xAA, 0xBB, 0xCC, 0x00, 0x00, 0x00, 0x01, 0x00, 0x52, 0x10, 0x3F, 0x00], 0);
    for (let i = 16; i < 80; i++) topazBuf[i] = (i * 5 + 1) & 0xFF;
    const topazTag = importRawBinary(topazBuf, 'rumble_u.bin');
    assert.equal(topazTag.family, 'type1');
    const hr0Doc = describeType2Byte(topazTag, 0, 0);
    assert.ok(hr0Doc.byteDesc.includes('Topaz 512'));
    assert.equal(hr0Doc.bits.length, 2);
    assert.ok(describeType2Byte(topazTag, 2, 2).byteDesc.includes('Pokemon Rumble U'));
    assert.equal(describeType2PageRole(topazTag, 5, 'user'), 'user · Rumble U');

    // 6. Bambu Lab Sector Trailer HKDF note & Block role badges
    const bambu = encodeBambuTag({ material: 'PLA', detailed_material: 'PLA Basic', color_hex: '#00AE42' }, '11223344');
    for (let i = 40 * 16; i < 41 * 16; i++) bambu.bytes[i] = 0xAB;
    const bambuTag = importRawBinary(bambu.bytes, 'bambu.mfd');
    assert.ok(describeMifareClassicByte(bambuTag, 0, 3, 0).pageDesc.includes('HKDF-SHA256'));
    assert.ok(describeMifareClassicByte(bambuTag, 10, 40, 0).byteName.includes('RSA-2048 Signature[0]'));
    assert.equal(describeMifareBlockRole(bambuTag, 1, 5, false), 'RGBA/Weight');
    assert.equal(describeMifareBlockRole(bambuTag, 10, 40, false), 'RSA-2048');
    assert.equal(describeMifareBlockRole(bambuTag, 0, 3, true), 'HKDF Keys');
  });
});

describe('Suite 30: Lazy Multi-Tag Bundle Indexing & Key Vault Tag Switching', () => {
  it('indexes multi-tag binary bundles in O(N) header time, decodes slots lazily, and clears Key Vault state across non-matching tags', () => {
    const slots = [];
    for (let i = 0; i < 64; i++) {
      const uid = new Uint8Array([0x04, 0x20, i & 0xFF, 0x10, 0x20, 0x30, (i * 3) & 0xFF]);
      const { bcc0, bcc1 } = computeBcc(uid);
      const s = new Uint8Array(572);
      s.set([uid[0], uid[1], uid[2], bcc0, uid[3], uid[4], uid[5], uid[6]], 0);
      s.set([bcc1, 0x48, 0x0F, 0xE0, 0xF1, 0x10, 0xFF, 0xEE], 8);
      s.set([0x01, i & 0xFF, 0x00, 0x00], 21 * 4);
      s.set([0x00, i & 0xFF, i % 2 === 0 ? 0x09 : 0x0C, 0x02], 22 * 4);
      s.fill(0xFF, 540, 572);
      slots.push(s);
    }
    const bundle = concatBytes(...slots);
    const summary = summarizeMultiTagBundle(bundle, 'test64.bin');
    assert.equal(summary.slotCount, 64);
    assert.equal(summary.slotSize, 572);
    assert.equal(summary.slots[0].series_name, 'The Legend of Zelda');
    assert.equal(summary.slots[1].series_name, 'Kirby');
    const tag7 = importBundleSlot(bundle, 7, 'test64.bin');
    assert.equal(tag7.bundle_source.slot_index, 7);
    assert.equal(tag7.uid_compact, summary.slots[7].uid_compact);
    assert.equal(tag7.proprietary_tag.amiibo.series_name, 'Kirby');
    assert.throws(() => importBundleSlot(bundle, 64, 'test64.bin'), RangeError);

    // Verify Key Vault auto-applies on Amiibo and returns null when switching to a filament NTAG215
    const synthKey = new Uint8Array(160);
    for (let i = 0; i < 16; i++) { synthKey[i] = 0x21 + i; synthKey[80 + i] = 0xA1 + i; }
    synthKey.set(new TextEncoder().encode('unfixed infos'), 0x10);
    synthKey[0x1F] = 14;
    synthKey.set(new TextEncoder().encode('locked secret'), 80 + 0x10);
    synthKey[80 + 0x1F] = 16;
    for (let i = 0; i < 32; i++) { synthKey[0x30 + i] = (i * 5 + 9) & 0xFF; synthKey[80 + 0x30 + i] = (i * 13 + 7) & 0xFF; }
    const kv = createKeyVault({ storage: { getItem: () => null, setItem: () => {}, removeItem: () => {} } });
    kv.importKeyFile(synthKey, 'key_retail.bin');
    const osRec = encodeOpenSpoolNdefRecord({ brand: 'Polymaker', material: 'PLA', color_hex: '#112233', min_temp_c: 200, max_temp_c: 220 });
    const osNtag = new Uint8Array(540);
    osNtag.set([0x04, 0x11, 0x22, 0x88 ^ 0x04 ^ 0x11 ^ 0x22, 0x33, 0x44, 0x55, 0x66, 0x33 ^ 0x44 ^ 0x55 ^ 0x66, 0x48, 0x00, 0x00, 0xE1, 0x10, 0x3E, 0x00], 0);
    osNtag.set(wrapNdefTlv(encodeRecords([osRec])), 16);
    const osTag = importRawBinary(osNtag, 'openspool_pla.bin');
    assert.equal(kv.applyToTag(osTag), null);
    assert.equal(osTag.proprietary_tag, null);
    assert.equal(osTag.filament_tag.format, 'openspool');
  });
});

describe('Suite 31: Type 2 Lock Control TLV (0x01) Detection, Prepending & Bit-Level Memory Explorer', () => {
  it('detects factory Lock Control TLV (0x01), computes 137B NTAG213 effective max NDEF, writes chip-matched 0x01 prefix, and decodes bitfields in Memory Explorer', async () => {
    const { describeType2PageRole } = await import('../js/memdocs.js');

    // 1. Reproduce the 8B Text "A" NTAG213 factory-formatted sticker (8 / 137B) vs phone-rewritten (8 / 144B)
    const ndefA = encodeRecords([{ kind: 'text', text: 'A', lang: 'en', encoding: 'utf-8' }]);
    assert.equal(ndefA.length, 8);
    const factoryTlv = wrapNdefTlv(ndefA, { prependLockTlv: true, chip: 'NTAG213' });
    assert.equal(fmtHex(factoryTlv.slice(0, 5)), '01 03 A0 0C 34');
    assert.equal(factoryTlv.length, 16); // 5B Lock TLV + 2B (03 08) + 8B NDEF + 1B (FE)

    const ntag213Dump = new Uint8Array(180); // 45 pages x 4B
    const uid = parseHex('04 11 22 33 44 55 66');
    const { bcc0, bcc1 } = computeBcc(uid);
    ntag213Dump.set([uid[0], uid[1], uid[2], bcc0, uid[3], uid[4], uid[5], uid[6], bcc1, 0x48, 0x00, 0x00], 0);
    ntag213Dump.set([0xE1, 0x10, 0x12, 0x00], 12); // NTAG213 CC = 144B
    ntag213Dump.set(factoryTlv, 16); // Page 4..7
    // Verify 'A' (0x41) sits at Page 7, Byte 2 (offset 16 + 14 = 30 -> Page 7 byte 2)
    assert.equal(ntag213Dump[7 * 4 + 2], 0x41);

    const parsedTag = importRawBinary(ntag213Dump, 'fridge_magnet_A.bin');
    assert.equal(parsedTag.chip, 'NTAG213');
    assert.equal(parsedTag.used_bytes, 8);
    assert.equal(parsedTag.records[0].text, 'A');
    assert.ok(parsedTag.tlv_layout);
    assert.equal(parsedTag.tlv_layout.has_lock_control, true);
    assert.equal(parsedTag.tlv_layout.lock_control_hex, '01 03 A0 0C 34');
    assert.equal(parsedTag.tlv_layout.lock_byte_addr, 160);
    assert.equal(parsedTag.tlv_layout.lock_page, 40);
    assert.equal(parsedTag.tlv_layout.lock_bits, 12);
    assert.equal(parsedTag.tlv_layout.bytes_per_lock_bit, 8);
    assert.equal(parsedTag.tlv_layout.prefix_bytes, 5);
    assert.equal(parsedTag.tlv_layout.ndef_start_page, 5);
    assert.equal(parsedTag.tlv_layout.ndef_start_byte, 1);
    assert.equal(parsedTag.tlv_layout.effective_max_ndef_bytes, 137);

    // 2. Memory Explorer role labels and bit-by-bit inspector on every byte of 01 03 A0 0C 34
    assert.equal(describeType2PageRole(parsedTag, 4, 'user'), 'user · Lock TLV');
    assert.equal(describeType2PageRole(parsedTag, 5, 'user'), 'user · Lock+NDEF');
    assert.ok(describeType2Byte(parsedTag, 4, 0).title.includes('Lock Control TLV (0x01)'));
    assert.ok(describeType2Byte(parsedTag, 4, 1).byteDesc.includes('3-byte Lock Control descriptor'));
    const posDoc = describeType2Byte(parsedTag, 4, 2); // 0xA0
    assert.ok(posDoc.byteDesc.includes('Page 40'));
    assert.equal(posDoc.bits.length, 2); // PagesAddr, ByteOffset
    const sizeDoc = describeType2Byte(parsedTag, 4, 3); // 0x0C
    assert.ok(sizeDoc.byteDesc.includes('12 dynamic lock bits'));
    const ctrlDoc = describeType2Byte(parsedTag, 5, 0); // 0x34
    assert.equal(ctrlDoc.bits.length, 2); // BytesLockedPerBit, BytesPerPage
    assert.ok(ctrlDoc.byteDesc.includes('8 bytes'));
    // Page 5 Byte 1 is the shifted NDEF Message TLV (0x03)!
    assert.ok(describeType2Byte(parsedTag, 5, 1).title.includes('NDEF Message TLV (0x03)'));

    // 3. Chip-specific factory Lock Control TLV resolution (48B Ultralight returns null; NTAG215 -> Page 130; NTAG216 -> Page 226)
    assert.equal(getFactoryLockControlTlv('NTAG210'), null);
    assert.equal(getFactoryLockControlTlv(48), null);
    const d215 = decodeControlTlvValue(0x01, getFactoryLockControlTlv('NTAG215').slice(2));
    assert.equal(d215.page, 130);
    const d216 = decodeControlTlvValue(0x01, getFactoryLockControlTlv('NTAG216').slice(2));
    assert.equal(d216.page, 226);

    // 4. End-to-end hardware writeNdef + readTag round-trip on MockNTAG215 with prependLockTlv: true vs false
    const mockCard = new MockNTAG215();
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(mockCard));
    const tm = new TagManager(drv);

    const wDefault = await tm.writeNdef([{ kind: 'text', text: 'B', lang: 'en' }]);
    assert.equal(wDefault.lock_tlv_bytes, 0);
    const rDefault = await tm.readTag();
    assert.equal(rDefault.tlv_layout.has_lock_control, false);
    assert.equal(rDefault.tlv_layout.ndef_tlv_offset, 0);

    const wWithLock = await tm.writeNdef([{ kind: 'text', text: 'B', lang: 'en' }], { prependLockTlv: true });
    assert.equal(wWithLock.lock_tlv_bytes, 5);
    assert.equal(wWithLock.lock_tlv_hex, '01 03 88 0A 66');
    const rWithLock = await tm.readTag();
    assert.equal(rWithLock.tlv_layout.has_lock_control, true);
    assert.equal(rWithLock.tlv_layout.lock_page, 130);
    assert.equal(rWithLock.tlv_layout.ndef_tlv_offset, 5);
    assert.equal(rWithLock.records[0].text, 'B');
    await drv.disconnect();

    // 5. Custom Lock Control TLV value presets & 3-byte / 5-byte hex override (incl. NTAG 224 DNA 01 03 E0 0A 44)
    assert.equal(LOCK_CONTROL_TLV_PRESETS.length, 6);
    const preset224 = decodeControlTlvValue(0x01, parseHex('E0 0A 44'));
    assert.equal(preset224.byteAddr, 224); // Page 56 (0x38)
    assert.equal(preset224.count, 10);
    assert.equal(preset224.bytesPerLockBit, 16); // 4 pages per lock bit
    assert.equal(fmtHex(parseCustomLockControlTlv('A0 10 44')), '01 03 A0 10 44');
    assert.equal(fmtHex(parseCustomLockControlTlv('0103900A34')), '01 03 90 0A 34');
    assert.throws(() => parseCustomLockControlTlv('02 03 A0 10 44'), /begin with 01 03/i);
    assert.throws(() => parseCustomLockControlTlv('AABB'), /3 value bytes/i);
    assert.throws(() => parseCustomLockControlTlv('ZZ 10 44'), /non-hex/i);

    const mockOverride = new MockNTAG215();
    const drvOverride = new PN532Driver();
    await drvOverride.connect(new MockPN532Transport(mockOverride));
    const mgrOverride = new TagManager(drvOverride);
    await mgrOverride.writeNdef(
      [{ kind: 'text', lang: 'en', text: 'A' }],
      { prependLockTlv: true, lockTlvHex: 'A0 10 44', lockTlvSourceChip: '' },
    );
    const readOverride = await mgrOverride.readTag();
    await drvOverride.disconnect();
    assert.equal(readOverride.tlv_layout.has_lock_control, true);
    assert.equal(readOverride.tlv_layout.lock_control_hex, '01 03 A0 10 44');
    assert.equal(readOverride.records[0].text, 'A');

    // Saved Write Profile JSON with custom lockTlvHex preserves exact custom 01 03 bytes on importTagJson
    const customProfileTag = importTagJson(JSON.stringify({
      name: 'CloneSticker203',
      records: [{ kind: 'text', lang: 'en', text: 'B' }],
      prependLockTlv: true,
      lockTlvMode: 'A0 10 44',
      lockTlvHex: '01 03 A0 10 44',
    }));
    assert.equal(customProfileTag.tlv_layout.lock_control_hex, '01 03 A0 10 44');
  });
});


describe('Suite 32: Comprehensive Lossless JSON Save/Import Across All Tag Families, Features & Underlying Data', () => {
  function assertNoNonJsonTypes(val, path = 'tag') {
    if (val === null || val === undefined) return;
    assert.notEqual(typeof val, 'bigint', `${path} must not be BigInt`);
    assert.notEqual(typeof val, 'function', `${path} must not be Function`);
    if (typeof val === 'number') assert.ok(Number.isFinite(val), `${path} must be finite`);
    assert.equal(ArrayBuffer.isView(val), false, `${path} must not be TypedArray`);
    assert.equal(val instanceof ArrayBuffer, false, `${path} must not be ArrayBuffer`);
    assert.equal(val instanceof Map, false, `${path} must not be Map`);
    assert.equal(val instanceof Set, false, `${path} must not be Set`);
    if (Array.isArray(val)) {
      val.forEach((v, i) => assertNoNonJsonTypes(v, `${path}[${i}]`));
    } else if (typeof val === 'object') {
      for (const [k, v] of Object.entries(val)) assertNoNonJsonTypes(v, `${path}.${k}`);
    }
  }

  function assertNoMangledTypedArraysInParsedJson(val, path = 'json') {
    if (val === null || val === undefined) return;
    assertNoNonJsonTypes(val, path);
    if (Array.isArray(val)) {
      val.forEach((v, i) => assertNoMangledTypedArraysInParsedJson(v, `${path}[${i}]`));
    } else if (typeof val === 'object') {
      const keys = Object.keys(val);
      if (keys.length >= 4 && keys.every((k, idx) => k === String(idx) && typeof val[k] === 'number')) {
        assert.fail(`${path} was serialized as a mangled numeric-key TypedArray object instead of hex`);
      }
      for (const [k, v] of Object.entries(val)) assertNoMangledTypedArraysInParsedJson(v, `${path}.${k}`);
    }
  }

  function assertLosslessJsonRoundTrip(tag, label = 'tag') {
    const json = exportTagJson(tag);
    const rawParsed = JSON.parse(json);
    assert.equal(rawParsed.schema, 'field532-tag-dump-v2');
    assert.equal(rawParsed.schema_version, 2);
    assertNoMangledTypedArraysInParsedJson(rawParsed, label);
    const reloaded = importTagJson(json);
    for (const [key, expectedVal] of Object.entries(tag)) {
      if (expectedVal === undefined) continue;
      assert.deepStrictEqual(reloaded[key], expectedVal, `${label}: key "${key}" lost or altered during JSON round-trip`);
    }
    return reloaded;
  }

  it('losslessly round-trips every tag family and underlying RF/silicon handshake field (Type 1, Type 2, Type 3 FeliCa, Type 4A ATS, Type 4B ATQB, MIFARE Mini/1K/4K, DESFire/424, EMV, all 7 Security Cards)', async () => {
    // 1. Live Type 1 Jewel/Topaz 96 read captures hr_hex, all 30 4-byte pages, NDEF, and round-trips JSON + 120B raw .bin
    const t1Mem = new Uint8Array(120);
    t1Mem.set(parseHex('11223344'), 0);
    const t1Transport = new MockPN532Transport(null);
    const origT1W = t1Transport.write.bind(t1Transport);
    t1Transport.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origT1W(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        t1Transport._enqueue(cmd, p.payload[2] === 0x04
          ? concatBytes(new Uint8Array([0x01, 0x01, 0x0C, 0x00]), parseHex('11223344'))
          : new Uint8Array([0x00]));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2);
        if (d[0] === 0x53) { t1Mem[d[1]] = d[2]; t1Transport._enqueue(cmd, new Uint8Array([0x00])); return; }
        if (d[0] === 0x00) { t1Transport._enqueue(cmd, concatBytes(new Uint8Array([0x00, 0x11, 0x00]), t1Mem)); return; }
      }
      return origT1W(bytes);
    };
    const t1Drv = new PN532Driver();
    await t1Drv.connect(t1Transport);
    const t1Mgr = new TagManager(t1Drv);
    await t1Mgr.writeNdef([{ kind: 'text', lang: 'en', text: 'Topaz96' }]);
    const liveTopaz = await t1Mgr.readTag();
    await t1Drv.disconnect();
    assert.equal(liveTopaz.hr_hex, '11 00');
    assert.equal(liveTopaz.pages.length, 30);
    const reloadedTopaz = assertLosslessJsonRoundTrip(liveTopaz, 'Live Type 1 Topaz 96');
    const topazRaw = exportRawBinary(reloadedTopaz);
    assert.equal(topazRaw.length, 120);
    const topazFromBin = importRawBinary(topazRaw, 'topaz96.bin');
    assert.equal(topazFromBin.family, 'type1');
    assert.equal(topazFromBin.records[0].text, 'Topaz96');

    // 2. Live Type 3 FeliCa read captures IDm, PMm, polling system code, AIB, NDEF service blocks, and custom service reads
    const fBlocks = Array.from({ length: 8 }, () => new Uint8Array(16));
    const idm = parseHex('0102030405060708');
    const pmm = parseHex('00F1000000014300');
    const sysCode = parseHex('12FC');
    const fTransport = new MockPN532Transport(null);
    const origFW = fTransport.write.bind(fTransport);
    fTransport.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origFW(bytes); }
      const cmd = p.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        if (p.payload[2] === 0x01) {
          const polRes = concatBytes(new Uint8Array([20, 0x01]), idm, pmm, sysCode);
          fTransport._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01]), polRes));
        } else fTransport._enqueue(cmd, new Uint8Array([0x00]));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const d = p.payload.slice(2);
        if (d[1] === 0x08) { fBlocks[d[15]] = d.slice(16, 32); fTransport._enqueue(cmd, concatBytes(new Uint8Array([0x00, 12, 0x09]), idm, new Uint8Array([0x00, 0x00]))); return; }
        if (d[1] === 0x06) { fTransport._enqueue(cmd, concatBytes(new Uint8Array([0x00, 29, 0x07]), idm, new Uint8Array([0x00, 0x00, 0x01]), fBlocks[d[15]])); return; }
      }
      return origFW(bytes);
    };
    const fDrv = new PN532Driver();
    await fDrv.connect(fTransport);
    const fMgr = new TagManager(fDrv);
    await fMgr.writeNdef([{ kind: 'uri', prefix: 'https://', uri: 'felica.json.test' }]);
    const liveFelica = await fMgr.readTag();
    await fDrv.disconnect();
    assert.ok(liveFelica.felica);
    assert.equal(liveFelica.felica.pmm, fmtHex(pmm));
    assert.equal(liveFelica.felica.polling_system_code, '12FC');
    assert.ok(liveFelica.felica.attribute_block_hex.length > 0);
    assert.ok(liveFelica.felica.ndef_blocks.length >= 1);
    liveFelica.felica.services = { '090F': [{ block: 0, hex: '16 01 00 02 1E 99 01 01 00 02 E8 03 00 00 01 00', ascii: '................' }] };
    liveFelica.felica.last_service_result = { idm: fmtHex(idm), service: '090F', blocks: liveFelica.felica.services['090F'] };
    assertLosslessJsonRoundTrip(liveFelica, 'Live Type 3 FeliCa + Services');

    // 3. Live Type 2 NTAG215 with Lock Control TLV, Post-0xFE Stego Vault, EV1 counters, Tamper status, Version, Sig & Co-detected targets
    const mock215 = new MockNTAG215();
    const t2Drv = new PN532Driver();
    await t2Drv.connect(new MockPN532Transport(mock215));
    const t2Mgr = new TagManager(t2Drv);
    await t2Mgr.writeNdef(
      [{ kind: 'text', lang: 'en', text: 'FullType2' }],
      { prependLockTlv: true, hiddenMode: 'stego', hiddenText: 'VaultSecret', hiddenPassphrase: 'k' },
    );
    const liveType2 = await t2Mgr.readTag();
    liveType2.ev1_counters = await t2Mgr.readUltralightEv1Counters();
    liveType2.tamper_status = { state: 'SEALED (Intact)', rawHex: '43 43 43 43', intact: true };
    liveType2.co_detected_targets = [
      { tg: 1, protocol: 'ISO14443-A', uid: liveType2.uid, uid_compact: liveType2.uid_compact, atqa: '00 44', sak: '0x00' },
      { tg: 2, protocol: 'ISO14443-A', uid: '04 99 88 77 66 55 44', uid_compact: '04998877665544', atqa: '00 44', sak: '0x00' },
    ];
    liveType2.custom_extension_field = { note: 'forward-compatible passthrough', version: 1 };
    await t2Drv.disconnect();
    assert.ok(liveType2.version_hex.length > 0);
    assert.equal(liveType2.header_layout, 'ntag21x_standard');
    assert.equal(liveType2.tlv_layout.has_lock_control, true);
    assert.equal(liveType2.hidden_data.hasStegoVault, true);
    assert.ok(liveType2.credentials);
    assertLosslessJsonRoundTrip(liveType2, 'Full Live Type 2 + LockTLV + Stego + EV1 + Tamper + Custom');
    // Verify Flipper .nfc round-trip also preserves version_hex, signature, and counter
    const flp2 = importFlipperNfc(exportFlipperNfc(liveType2));
    assert.equal(flp2.version_hex, liveType2.version_hex);
    assert.equal(flp2.counter, liveType2.counter);
    assert.equal(flp2.tlv_layout.has_lock_control, true);

    // 4. Type 4A (DESFire + NTAG 424 SUN + ATS), Type 4B (ATQB + ATTRIB), EMV (+ public_details), and all 7 Security Smartcards
    const richSmartcard = importTagJson(exportTagJson({
      protocol: 'ISO14443-A',
      chip: 'NTAG 424 DNA / Multi-Applet Composite',
      family: 'type4',
      uid: '04 11 22 33 44 55 66',
      uid_compact: '04112233445566',
      atqa: '03 44',
      sak: '0x20',
      ats_hex: '06 75 77 81 02 80',
      atqb_hex: '50 AA BB CC DD 00 00 00 00 80 81 71',
      attrib_hex: '00',
      user_bytes: 416,
      used_bytes: 22,
      writable: false,
      locked: true,
      cc_hex: '00 0F 20 00 3B 00 34 04 06 E1 04 01 A0 00 FF',
      ndef_hex: fmtHex(encodeRecords([{ kind: 'uri', prefix: 'https://', uri: 'sun.example/?picc_data=0011&cmac=2233' }])),
      desfire: {
        chip: 'NTAG 424 DNA', hwVendor: 'NXP', hwVersion: '48.0', swVersion: '1.2', storage: '416 B', freeMemory: 256,
        batch: '1122334455', production: 'W42 / 2026',
        piccKeySettings: { keyType: 'AES-128', allowChangeMasterKey: true, maxKeys: 5 }, piccKey0Version: 1,
        postureFindings: ['Factory key version'],
        sun: [{ params: { picc_data: '0011', cmac: '2233' } }],
        applications: [{ aid: 'D27600', files: [{ id: 2, type: 'StandardData', comm: 'Plain', size: 256, access: '00E0' }] }],
      },
      emv: {
        apps: [{ aid: 'A0000000031010', label: 'VISA', knownName: 'Visa Credit/Debit', priority: 1 }],
        raw_tlv: '6F (32B)',
        public_details: { A0000000031010: { aid: 'A0000000031010', label: 'VISA', panMasked: '4111********1111', expiry: '12/29', recordsRead: 3 } },
        last_public_result: { aid: 'A0000000031010', label: 'VISA', panMasked: '4111********1111', expiry: '12/29', recordsRead: 3 },
      },
      security_card: {
        fido2: { protocol: 'FIDO_2_1', versions: ['U2F_V2', 'FIDO_2_1'], aaguid: '2fc0579f-8113-47ea-b116-bb5a8db9202a', hardwareModel: 'Yubico YubiKey 5 NFC / 5C NFC', firmwareVersion: '5.4.3', options: { rk: true, uv: true } },
        openpgp: { present: true, cardholder: 'Risi<<Adam', signFp: '11'.repeat(20), decFp: '22'.repeat(20), authFp: '33'.repeat(20) },
        piv: { present: true, label: 'PIV Card', guid: '00112233-4455-6677-8899-AABBCCDDEEFF', expiry: '20300101', cert: { compressed: false, subject: 'CN=Adam', issuer: 'CN=CA', notBefore: '2025-01-01', notAfter: '2030-01-01', keyAlgo: 'ECDSA P-256', sha256Thumbprint: 'AA'.repeat(32), derBytesLen: 512 } },
        epassport: { present: true, paceSupported: true, paceProtocols: [{ oid: '0.4.0.127.0.7.2.2.4.2.2', name: 'PACE-ECDH-GM-AES-CBC-CMAC-128' }] },
        seos: { present: true, aid: 'A0000004400001010001', fciHex: '6F10840A' },
        calypso: { present: true, label: '1TIC.ICA', environmentHex: '2001020304' },
        mifare_plus: { present: true, securityLevel: 'SL3', aesEnforced: true, detail: 'Proximity Check & AES enforced' },
      },
    }));
    assertLosslessJsonRoundTrip(richSmartcard, 'Type 4A/4B + DESFire/424 + EMV + All 7 Security Smartcards');
  });

  it('losslessly round-trips all 6 3D printer filament formats, all 5 gaming tag formats (including decrypted Amiibo & bundle metadata), MIFARE Mini/1K/4K, and all 32 NDEF record types', async () => {
    const { buildPublicKeyCardRecord, generateKeypair } = await import('../js/keypair_lab.js');

    // 1. All 6 Filament formats (Bambu Lab MIFARE 1K + Flipper .nfc, Creality CFS, Anycubic ACE Pro, OpenSpool, OpenTag3D, OpenPrintTag)
    const bambuBytes = encodeBambuTag({ material: 'PLA', detailed_material: 'PLA Matte', color_hex: '#112233', spool_weight_g: 1000 }, 'A1B2C3D4').bytes;
    const bambuTag = importRawBinary(bambuBytes, 'bambu.mfd');
    assert.equal(bambuTag.filament_tag.format, 'bambu_lab');
    assert.ok(bambuTag.credentials.keys_a.length > 0);
    assertLosslessJsonRoundTrip(bambuTag, 'Bambu Lab MIFARE 1K');
    // Verify Flipper .nfc Bambu import also detects filament_tag!
    const bambuFromFlp = importFlipperNfc(exportFlipperNfc(bambuTag));
    assert.ok(bambuFromFlp.filament_tag);
    assert.equal(bambuFromFlp.filament_tag.format, 'bambu_lab');

    const cfsBytes = encodeCrealityCfsBlocks({ material: 'PETG', color_hex: '#FF5500', filament_length_m: 330 }, '55667788').bytes;
    const cfsTag = importRawBinary(cfsBytes, 'creality.mfd');
    assert.equal(cfsTag.filament_tag.format, 'creality_cfs');
    assertLosslessJsonRoundTrip(cfsTag, 'Creality CFS MIFARE 1K');

    const aceBytes = encodeAnycubicAcePages({ brand: 'Anycubic', material: 'ASA', color_hex: '#0088FF', min_temp_c: 240, max_temp_c: 265 }, '04112233445566').bytes;
    const aceTag = importRawBinary(aceBytes, 'ace.bin');
    assert.equal(aceTag.filament_tag.format, 'anycubic_ace');
    assertLosslessJsonRoundTrip(aceTag, 'Anycubic ACE Pro Type 2');

    // 2. Gaming formats: Decrypted Amiibo v2 + bundle_source, Amiibo v3 I2C 2K, LEGO Dimensions, Skylanders (1K), Disney Infinity (Mini 320B), Topaz 512
    const synthKey = new Uint8Array(160);
    for (let i = 0; i < 16; i++) { synthKey[i] = 0x21 + i; synthKey[80 + i] = 0xA1 + i; }
    synthKey.set(new TextEncoder().encode('unfixed infos'), 0x10); synthKey[0x1F] = 14;
    synthKey.set(new TextEncoder().encode('locked secret'), 80 + 0x10); synthKey[80 + 0x1F] = 16;
    for (let i = 0; i < 32; i++) { synthKey[0x30 + i] = (i * 5 + 9) & 0xFF; synthKey[80 + 0x30 + i] = (i * 13 + 7) & 0xFF; }
    const plainAmi = new Uint8Array(540);
    const amiUid = parseHex('04 12 34 56 78 9A BC');
    const amiBcc = computeBcc(amiUid);
    plainAmi.set([amiUid[0], amiUid[1], amiUid[2], amiBcc.bcc0, amiUid[3], amiUid[4], amiUid[5], amiUid[6]], 0x1D4);
    plainAmi[0] = amiBcc.bcc1;
    plainAmi.set([0x48, 0x0F, 0xE0, 0xF1, 0x10, 0xFF, 0xEE], 1);
    plainAmi[0x028] = 0xA5; plainAmi[0x02A] = 5; plainAmi[0x02C] = 0x30;
    plainAmi.set([0x00, 0x53, 0x00, 0x61, 0x00, 0x6D], 0x038); // "Sam"
    plainAmi.set([0x10, 0x1C, 0x94, 0x00], 0x0B6);
    plainAmi.set([0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x09, 0x02], 0x1DC);
    const encAmi = encryptAmiibo(plainAmi, synthKey, null, { ensureStandardLocks: true });
    const slot572 = concatBytes(encAmi.tag540, new Uint8Array(32).fill(0xFF));
    const bundle2 = concatBytes(slot572, slot572);
    const amiSlot0 = importBundleSlot(bundle2, 0, 'zelda_pack.bin');
    const kv = createKeyVault({ storage: { getItem: () => null, setItem: () => {}, removeItem: () => {} } });
    kv.importKeyFile(synthKey, 'key_retail.bin');
    kv.applyToTag(amiSlot0);
    assert.equal(amiSlot0.decrypted_data.verified, true);
    assert.ok(amiSlot0.bundle_source);
    assertLosslessJsonRoundTrip(amiSlot0, 'Decrypted Amiibo v2 + Bundle Source');

    // MIFARE Classic Mini (320B Disney Infinity) JSON + 320B raw binary export fix + Flipper MINI round-trip
    const diMini = new Uint8Array(320);
    diMini.set(parseHex('11 22 33 44'), 0);
    diMini[4] = 0x11 ^ 0x22 ^ 0x33 ^ 0x44;
    diMini[5] = 0x09;
    diMini.set(parseHex('04 00'), 6);
    diMini.set(parseHex('AA BB CC 00 00 20 13'), 16);
    for (let s = 0; s < 5; s++) {
      diMini.set(parseHex('D1 D2 D3 D4 D5 D6 FF 07 80 69 D1 D2 D3 D4 D5 D6'), (s * 4 + 3) * 16);
    }
    const miniTag = importRawBinary(diMini, 'infinity.bin');
    assert.equal(miniTag.chip, 'MIFARE Classic Mini');
    assert.equal(miniTag.sectors.length, 5);
    const miniReloaded = assertLosslessJsonRoundTrip(miniTag, 'MIFARE Classic Mini 320B');
    assert.equal(exportRawBinary(miniReloaded).length, 320);
    const miniFlp = importFlipperNfc(exportFlipperNfc(miniReloaded));
    assert.equal(miniFlp.chip, 'MIFARE Classic Mini');
    assert.equal(miniFlp.sectors.length, 5);

    // Amiibo v3 (NTAG I2C Plus 2K, 2048B), LEGO Dimensions (NTAG213, 180B), Skylanders (MIFARE 1K, 1024B), Topaz 512 (512B)
    const amiV3Buf = new Uint8Array(2048);
    amiV3Buf.set(parseHex('04 2A 35 2A AB 1F 90 00 44 00 0F E0 F1 10 FF EE'), 0);
    amiV3Buf.set(parseHex('1F 00 00 00'), 21 * 4);
    amiV3Buf.set(parseHex('04 C4 1E 03'), 22 * 4);
    amiV3Buf.set(parseHex('02 00 4C 98'), 240 * 4);
    const amiV3Tag = importRawBinary(amiV3Buf, 'amiibo_v3.bin');
    assert.equal(amiV3Tag.proprietary_tag.kind, 'gaming_amiibo');
    assert.equal(amiV3Tag.proprietary_tag.amiibo.is_i2c_2k, true);
    assertLosslessJsonRoundTrip(amiV3Tag, 'Amiibo v3 NTAG I2C Plus 2K');

    const legoBuf = new Uint8Array(180);
    legoBuf.set(parseHex('04 AA BB CC DD EE FF 00'), 0);
    legoBuf.set(parseHex('12 34 56 78'), 36 * 4);
    legoBuf.set(parseHex('9A BC DE F0'), 37 * 4);
    legoBuf.set(parseHex('00 01 00 00'), 38 * 4);
    legoBuf.set(parseHex('00 00 00 2B'), 41 * 4);
    const legoTag = importRawBinary(legoBuf, 'lego_dim.bin');
    assert.equal(legoTag.proprietary_tag.kind, 'gaming_lego_dimensions');
    assertLosslessJsonRoundTrip(legoTag, 'LEGO Dimensions NTAG213 180B');

    const skyBuf = new Uint8Array(1024);
    skyBuf.set(parseHex('AA BB CC DD'), 0);
    skyBuf[4] = 0xAA ^ 0xBB ^ 0xCC ^ 0xDD;
    skyBuf[5] = 0x08;
    skyBuf.set(parseHex('04 00 00 00 00 00 00 00 00 00 00 00 01 00 12 34'), 16);
    skyBuf.set(parseHex('4B 0B 20 10 7C CB'), 48);
    const skyTag = importRawBinary(skyBuf, 'skylanders.dump');
    assert.equal(skyTag.proprietary_tag.kind, 'gaming_skylanders');
    assertLosslessJsonRoundTrip(skyTag, 'Skylanders MIFARE 1K');

    const topaz512Buf = new Uint8Array(512);
    topaz512Buf.set(parseHex('12 00 11 22 33 44'), 0);
    topaz512Buf.set(parseHex('AA BB CC DD EE FF 11 22 33 44 55 66 77 88 99 01'), 16);
    const topaz512Tag = importRawBinary(topaz512Buf, 'topaz512.bin');
    assert.equal(topaz512Tag.family, 'type1');
    assert.equal(topaz512Tag.chip, 'Topaz 512');
    assert.equal(topaz512Tag.proprietary_tag.kind, 'gaming_topaz512');
    assertLosslessJsonRoundTrip(topaz512Tag, 'Topaz 512 Type 1');

    // MIFARE Classic 4K (4096B, 40 sectors)
    const mfc4k = new Uint8Array(4096);
    mfc4k.set(parseHex('AA BB CC DD 00 18 02 00'), 0);
    mfc4k[4] = 0xAA ^ 0xBB ^ 0xCC ^ 0xDD;
    const tag4k = importRawBinary(mfc4k, 'card4k.mfd');
    assert.equal(tag4k.sectors.length, 40);
    assertLosslessJsonRoundTrip(tag4k, 'MIFARE Classic 4K');

    // 3. Multi-record tag exercising all rich NDEF record types (including Smart Poster binary icon & field532:crypto)
    const { buildSignedDataCardRecord, parsePublicKeyCardRecord, verifySignedDataCardRecord, packHiddenF532Crypto } = await import('../js/keypair_lab.js');
    const kp = await generateKeypair('ed25519', 'OpsSigningKey');
    const pubCardRec = buildPublicKeyCardRecord(kp);
    const signedCardRec = await buildSignedDataCardRecord({ ...kp, message: 'Signed JSON Round-Trip', label: 'OpsSig' });
    const allNdefRecords = [
      { kind: 'text', lang: 'en', text: 'Hello UTF8', encoding: 'utf-8' },
      { kind: 'text', lang: 'ja', text: 'NFC', encoding: 'utf-16' },
      { kind: 'uri', prefix: 'https://', uri: 'field532.dev/docs' },
      { kind: 'smart_poster', title: 'Field532', lang: 'en', uri: 'https://field532.dev', action: 'exec', size: 1024, mime_type: 'text/html', icon_mime: 'image/png', icon_hex: '89 50 4E 47 0D 0A 1A 0A' },
      { kind: 'wifi', ssid: 'LabNet', password: 'secret', auth: 'wpa2_personal', encryption: 'aes', mac: 'AA:BB:CC:DD:EE:FF' },
      { kind: 'vcard', name: 'Adam Risi', org: 'Field532', title: 'Engineer', phone: '+15550100', email: 'ajrisi@gmail.com', url: 'https://field532.dev', address: '123 RF Way', note: 'NFC' },
      { kind: 'calendar', title: 'RF Audit', start: '20261212T090000Z', end: '20261212T100000Z', location: 'Lab 1', description: 'Bring PN532' },
      { kind: 'email', to: 'ajrisi@gmail.com', subject: 'Dump', body: 'Attached' },
      { kind: 'tel', number: '+15550199' },
      { kind: 'sms', number: '+15550199', body: 'Ping' },
      { kind: 'geo', lat: '38.9399', lon: '-119.9772', query: 'Tahoe' },
      { kind: 'address', address: 'South Lake Tahoe, CA' },
      { kind: 'bluetooth', mac: '11:22:33:44:55:66', name: 'Speaker', cod: '240404' },
      { kind: 'ble_oob', mac: '66:55:44:33:22:11', addr_type: 'random', le_role: 'peripheral_only', name: 'Sensor', tk_hex: '00112233445566778899AABBCCDDEEFF' },
      { kind: 'facetime', mode: 'video', target: 'ajrisi@gmail.com' },
      { kind: 'shortcut', name: 'Run Lab', input: 'tag1' },
      { kind: 'crypto_uri', network: 'bitcoin', address: '1BoatSLRHtKNngkdXEeobR76b53LETtpyT', amount: '0.01', label: 'Tip' },
      { kind: 'social', platform: 'github', handle: 'ajrisi' },
      { kind: 'search', engine: 'google', query: 'PN532 datasheet' },
      { kind: 'matter', payload: 'MT:Y.K9042C00KA0648G00' },
      { kind: 'wifi_dpp', channel: '81/1', mac: 'AA:BB:CC:11:22:33', info: 'IoT', pubkey: 'MDkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDIgAD' },
      { kind: 'totp', issuer: 'Field532', account: 'adam', secret: 'JBSWY3DPEHPK3PXP', digits: 6, period: 30 },
      { kind: 'windows_launch', platform: 'Windows', app_id: 'Field532.App', args: '--debug' },
      { kind: 'ndpp', product: 'PN532 Module', gtin: '01234567890128', serial: 'SN-001', materials: 'FR4, Copper', url: 'https://field532.dev/p/1', notes: 'RoHS' },
      { kind: 'aar', package: 'dev.field532.app' },
      { kind: 'mime', mime_type: 'text/plain', payload: 'plain mime' },
      { kind: 'mime', mime_type: 'application/vnd.openprinttag', payload: 'A2 01 69 50 72 75 73 61 6D 65 6E 74 02 63 50 4C 41', as_hex: true },
      { kind: 'external', ext_type: 'field532.dev:custom', payload: 'ext-payload' },
      { kind: 'absolute_uri', uri: 'https://field532.dev/schema', payload_hex: 'DE AD BE EF' },
      { kind: 'handover', version: '1.3', carrier_refs: '0', cps: 1 },
      { kind: 'signature', version: 1, sig_type_id: 10, sig_hex: '30 06 02 01 01 02 01 02' },
      pubCardRec,
      signedCardRec,
      encodeOpenSpoolNdefRecord({ brand: 'Polymaker', material: 'PLA', color_hex: '#123456', min_temp_c: 195, max_temp_c: 220 }),
      encodeOpenTag3DNdefRecord({ brand: 'Prusa', material: 'PETG', color_hex: '#654321', min_temp_c: 230, max_temp_c: 250 }),
    ];
    const megaNdef = encodeRecords(allNdefRecords);
    const megaNdefTag = importRawBinary(megaNdef, 'all_records.ndef');
    assert.equal(megaNdefTag.records.length, allNdefRecords.length);
    const megaReloaded = assertLosslessJsonRoundTrip(megaNdefTag, 'All NDEF Record Types');
    assert.equal(megaReloaded.ndef_hex, fmtHex(megaNdef));
    const reloadedCryptoRecs = megaReloaded.records.filter((r) => r.kind === 'f532_crypto');
    assert.equal(reloadedCryptoRecs.length, 2);
    assert.ok(reloadedCryptoRecs[0].f532_crypto.data instanceof Uint8Array);
    assert.ok(reloadedCryptoRecs[0].f532_crypto.keyIdBytes instanceof Uint8Array);
    const parsedPubAfterJson = parsePublicKeyCardRecord(reloadedCryptoRecs[0].f532_crypto);
    const verifiedSigAfterJson = await verifySignedDataCardRecord(reloadedCryptoRecs[1].f532_crypto, parsedPubAfterJson);
    assert.equal(verifiedSigAfterJson.valid, true);
    assert.equal(verifiedSigAfterJson.message, 'Signed JSON Round-Trip');
    assert.ok(megaReloaded.records.find((r) => r.kind === 'smart_poster').icon_data_url.startsWith('data:image/png;base64,'));

    // 4. Hidden Post-0xFE Crypto Card (0xF5 0x34) lossless JSON round-trip & Uint8Array rehydration
    const hiddenCryptoRaw = packHiddenF532Crypto(signedCardRec);
    const hiddenT2Buf = new Uint8Array(540);
    hiddenT2Buf.set(parseHex('04 11 22 97 33 44 55 66 00 48 00 00 E1 10 3E 00'), 0);
    hiddenT2Buf[8] = 0x33 ^ 0x44 ^ 0x55 ^ 0x66;
    const visTlv = wrapNdefTlv(encodeRecords([{ kind: 'text', lang: 'en', text: 'Cover' }]));
    hiddenT2Buf.set(visTlv, 16);
    hiddenT2Buf.set(hiddenCryptoRaw, 16 + visTlv.length);
    const hiddenCryptoTag = importRawBinary(hiddenT2Buf, 'hidden_crypto.bin');
    assert.equal(hiddenCryptoTag.hidden_data.hasCryptoCard, true);
    const reloadedHiddenCrypto = assertLosslessJsonRoundTrip(hiddenCryptoTag, 'Hidden Post-0xFE Crypto Card');
    const verHiddenAfterJson = await verifySignedDataCardRecord(reloadedHiddenCrypto.hidden_data.cryptoCardDecoded, parsedPubAfterJson);
    assert.equal(verHiddenAfterJson.valid, true);
  });

  it('rehydrates legacy/minimal JSONs, Write record arrays, Saved Profiles, Sealed Evidence Bundles, and defensive TypedArray properties', () => {
    // 1. Minimal pages-only Type 2 JSON -> backfills header_layout, cc_hex, tlv_layout (137B Lock TLV), ndef_hex, records, hidden_data & credentials
    const tlv = concatBytes(
      wrapNdefTlv(encodeRecords([{ kind: 'text', lang: 'en', text: 'Z' }]), { prependLockTlv: true, chip: 'NTAG213' }),
      new TextEncoder().encode('TAIL'),
    );
    const dump180 = new Uint8Array(180);
    const uid = parseHex('04 22 33 44 55 66 77');
    const { bcc0, bcc1 } = computeBcc(uid);
    dump180.set([uid[0], uid[1], uid[2], bcc0, uid[3], uid[4], uid[5], uid[6], bcc1, 0x48, 0x00, 0x00, 0xE1, 0x10, 0x12, 0x00], 0);
    dump180.set(tlv, 16);
    const full = importRawBinary(dump180, 'z.bin');
    const minimalPagesOnlyJson = JSON.stringify({
      chip: 'NTAG213',
      uid: full.uid,
      user_bytes: 144,
      pages: full.pages,
    });
    const rehydrated = importTagJson(minimalPagesOnlyJson);
    assert.equal(rehydrated.family, 'type2');
    assert.equal(rehydrated.header_layout, 'ntag21x_standard');
    assert.equal(rehydrated.cc_hex, 'E1 10 12 00');
    assert.equal(rehydrated.tlv_layout.has_lock_control, true);
    assert.equal(rehydrated.tlv_layout.effective_max_ndef_bytes, 137);
    assert.equal(rehydrated.records[0].text, 'Z');
    assert.equal(rehydrated.hidden_data.detected, true);
    assert.equal(rehydrated.hidden_data.trailingAscii, 'TAIL');
    assert.ok(rehydrated.credentials);

    // 2. Minimal records-only tag JSON (no ndef_hex) -> encodes ndef_hex and enriches record metadata
    const minimalRecJson = importTagJson(JSON.stringify({
      chip: 'NTAG215',
      records: [{ kind: 'uri', prefix: 'https://', uri: 'minimal.example' }],
    }));
    assert.ok(minimalRecJson.ndef_hex.length > 0);
    assert.equal(minimalRecJson.records[0].full_uri, 'https://minimal.example');
    assert.ok(minimalRecJson.used_bytes > 0);

    // 3. Plain Write-tab NDEF array JSON & Saved Profile JSON (with filament auto-detection & prependLockTlv)
    const osRec = encodeOpenSpoolNdefRecord({ brand: 'eSUN', material: 'PLA+', color_hex: '#00FF88', min_temp_c: 205, max_temp_c: 225 });
    const fromArray = importTagJson(JSON.stringify([osRec]));
    assert.equal(fromArray.filament_tag.format, 'openspool');
    const fromProfile = importTagJson(JSON.stringify({ name: 'FactorySpool', records: [osRec], prependLockTlv: true }));
    assert.equal(fromProfile.profile_name, 'FactorySpool');
    assert.equal(fromProfile.tlv_layout.has_lock_control, true);
    assert.equal(fromProfile.filament_tag.format, 'openspool');

    // 4. Sealed Forensic Case Evidence Bundle round-trip & direct importTagJson extraction
    const sealed = buildSealedEvidenceBundle({
      caseId: 'CASE-JSON-AUDIT',
      analyst: 'Adam',
      fleetTags: [{ id: 1, label: 'Card #1 (NTAG213)', addedUtc: '2026-12-12T00:00:00Z', tag: rehydrated }],
    });
    const sealedStr = JSON.stringify(sealed, null, 2);
    assert.equal(verifySealedEvidenceBundle(sealedStr).valid, true);
    const fromSealed = importTagJson(sealedStr);
    assert.equal(fromSealed.records[0].text, 'Z');
    assert.equal(fromSealed.tlv_layout.has_lock_control, true);
    assert.equal(fromSealed.evidence_bundle_meta.case_id, 'CASE-JSON-AUDIT');

    // 5. Defensive Uint8Array replacer in exportTagJson converts stray binary views to clean hex strings
    const withRawBytes = { ...rehydrated, raw_extra_buf: new Uint8Array([0xCA, 0xFE, 0xBA, 0xBE]) };
    const safeLoaded = importTagJson(exportTagJson(withRawBytes));
    assert.equal(safeLoaded.raw_extra_buf, 'CA FE BA BE');
  });
});

describe('Suite 33: Real NTAG 424 DNA EV2 Auth, Zero-Math SUN Provisioner, Replay Verifier & Tap Simulator', () => {
  it('passes official NXP AN12196 & AN14137 test vectors (EV2 SV1/SV2, CommMode.Full 0x5F, ChangeKey 0xC4 JAMCRC32, and Table 2 PICCData)', async () => {
    const {
      jamCrc32, deriveEv2SessionKeys, computeEv2Iv, buildEv2FullCommand, verifyNtag424Sun,
    } = await import('../js/desfire.js');

    // 1. NXP AN14137 Table 41: EV2 SV1/SV2 session key derivation
    const k0 = new Uint8Array(16);
    const rndA = parseHex('E7 48 4A E2 23 1F 47 07 21 69 1D 51 40 6B 9A 3F');
    // RndB reconstructed from AN14137 Step 27 SV1: RndA[2..7] ^ RndB[0..5] = 1A A8 D1 00 D7 07, RndB[6..15] = 5C 29 83 F4 B1 CC AA 3F E1 CB
    const rndB0to5 = new Uint8Array(6);
    const xorTarget = parseHex('1A A8 D1 00 D7 07');
    for (let i = 0; i < 6; i++) rndB0to5[i] = rndA[2 + i] ^ xorTarget[i];
    const rndB = new Uint8Array([...rndB0to5, ...parseHex('5C 29 83 F4 B1 CC AA 3F E1 CB')]);
    const derived = deriveEv2SessionKeys(k0, rndA, rndB);
    assert.equal(
      fmtHex(derived.sv1).replace(/\s+/g, ''),
      'A55A00010080E7481AA8D100D7075C2983F4B1CCAA3FE1CB21691D51406B9A3F',
    );
    assert.equal(
      fmtHex(derived.sesAuthEncKey).replace(/\s+/g, ''),
      '36420D4070FF7E44D35194907025F409',
    );

    // 2. NXP AN12196 Rev 2.0 Section 5.9: CommMode.Full ChangeFileSettings (0x5F) IVc, ciphertext, and CMACt
    const sesEnc = parseHex('1309C877509E5A215007FF0ED19CA564');
    const sesMac = parseHex('4C6626F5E72EA694202139295C7A7FC7');
    const ti = parseHex('9D00C4DF');
    const cmdData = parseHex('4000E0C1F121200000430000430000');
    const ivc = computeEv2Iv(sesEnc, ti, 1, false);
    assert.equal(fmtHex(ivc).replace(/\s+/g, ''), '3E27082AB2ACC1EF55C57547934E9962');
    const framed5f = buildEv2FullCommand({
      cmd: 0x5F,
      cmdHeader: new Uint8Array([0x02]),
      cmdData,
      session: { sesAuthEncKey: sesEnc, sesAuthMacKey: sesMac, ti, cmdCtr: 1 },
    });
    assert.equal(fmtHex(framed5f.encCmdData).replace(/\s+/g, ''), '61B6D97903566E84C3AE5274467E89EA');
    assert.equal(fmtHex(framed5f.fullMac).replace(/\s+/g, ''), '7BD75F991CB7A2C18DA09EEF047A8D04');
    assert.equal(fmtHex(framed5f.macT).replace(/\s+/g, ''), 'D799B7C1A0EF7A04');
    assert.equal(framed5f.apduPayload.length, 0x19);

    // 3. NXP AN12196 Rev 2.0 Table 25: ChangeKey (0xC4) Case 1 JAMCRC-32 + CommMode.Full framing
    const newKey2 = parseHex('F3847D627727ED3BC9C4CC050489B966');
    const crc = jamCrc32(newKey2);
    assert.equal(fmtHex(crc).replace(/\s+/g, ''), '789DFADC');
    const ckPlain = new Uint8Array([...newKey2, 0x01, ...crc]);
    const framedC4 = buildEv2FullCommand({
      cmd: 0xC4,
      cmdHeader: new Uint8Array([0x02]),
      cmdData: ckPlain,
      session: {
        sesAuthEncKey: parseHex('4CF3CB41A22583A61E89B158D252FC53'),
        sesAuthMacKey: parseHex('5529860B2FC5FB6154B7F28361D30BF9'),
        ti: parseHex('7614281A'),
        cmdCtr: 2,
      },
    });
    assert.equal(
      fmtHex(framedC4.encCmdData).replace(/\s+/g, ''),
      '2CF362B7BF4311FF3BE1DAA295E8C68DE09050560D19B9E16C2393AE9CD1FAC7',
    );
    assert.equal(fmtHex(framedC4.macT).replace(/\s+/g, ''), '5D0CE20BCD1D06E6');

    // 4. NXP AN12196 Table 2: PICCData decryption vector
    const decPicc = verifyNtag424Sun({
      piccDataHex: 'EF963FF7828658A599F3041510671E88',
      sdmEncKeyHex: '00000000000000000000000000000000',
    });
    assert.equal(decPicc.piccDataTag, '0xC7');
    assert.equal(decPicc.uidCompact, '04DE5F1EACC040');
    assert.equal(decPicc.counter, 61);
  });

  it('computes exact File 02 byte offsets across URI prefixes and verifies generated SUN URLs + replay detection across all modes', async () => {
    const {
      buildNtag424SunTemplate, generateNtag424SunTap, verifyNtag424SunUrl,
    } = await import('../js/desfire.js');

    // 1. Standard https:// (8 chars -> 1B prefix 0x04): 2B NLEN + 4B SR header + 1B prefix + 18B "example.com/tap?p=" = offset 25
    const tHttps = buildNtag424SunTemplate({
      urlTemplate: 'https://example.com/tap?p={PICC}&c={CMAC}',
      accessHex: '00E0',
      macInputScope: 'dynamic_span',
    });
    assert.equal(tHttps.piccDataOffset, 25);
    assert.equal(tHttps.sdmMacInputOffset, 25);
    assert.equal(tHttps.sdmMacOffset, 60);
    assert.equal(tHttps.fileSize, 76);

    // 2. https://www. (12 chars -> 1B prefix 0x02): "example.com/tap?p=" is STILL 18B after prefix -> offset 25!
    const tWww = buildNtag424SunTemplate({
      urlTemplate: 'https://www.example.com/tap?p={PICC}&c={CMAC}',
      accessHex: '00E0',
      macInputScope: 'uri_body',
    });
    assert.equal(tWww.piccDataOffset, 25);
    assert.equal(tWww.sdmMacInputOffset, 7);
    assert.equal(tWww.sdmMacOffset, 60);

    // 3. Generate & verify across all 3 MAC scopes + Plain {UID}/{CTR} MSB-ASCII vs LSB-SV2 mode + path-style URLs
    const encKey = '101112131415161718191A1B1C1D1E1F';
    const macKey = '202122232425262728292A2B2C2D2E2F';
    for (const scope of ['dynamic_span', 'empty_sv2', 'uri_body']) {
      const tap = generateNtag424SunTap({
        urlTemplate: 'https://loyalty.app/redeem?p={PICC}&c={CMAC}',
        uidHex: '04AABBCCDDEEFF',
        counter: 42,
        sdmEncKeyHex: encKey,
        sdmMacKeyHex: macKey,
        macInputScope: scope,
      });
      const v = verifyNtag424SunUrl(tap.url, { sdmEncKeyHex: encKey, sdmMacKeyHex: macKey });
      assert.equal(v.cmacVerified, true, `Failed CMAC verification for scope=${scope}`);
      assert.equal(v.matchedScope, scope);
      assert.equal(v.uidCompact, '04AABBCCDDEEFF');
      assert.equal(v.counter, 42);
    }

    // Plain {UID} + {CTR} + {CMAC} (MSB-first ASCII counter "000105" = 261, LSB-first SV2 = 05 01 00)
    const plainTap = generateNtag424SunTap({
      urlTemplate: 'https://loyalty.app/tap?uid={UID}&ctr={CTR}&c={CMAC}',
      uidHex: '04112233445566',
      counter: 0x000105,
      sdmMacKeyHex: macKey,
      sdmMetaReadKeyNo: 0x0E,
      sdmFileReadKeyNo: 2,
    });
    assert.ok(plainTap.url.includes('ctr=000105'));
    const vPlain = verifyNtag424SunUrl(plainTap.url, { sdmMacKeyHex: macKey });
    assert.equal(vPlain.cmacVerified, true);
    assert.equal(vPlain.counter, 0x000105);

    // Path-style URL without query string + monotonic replay tracking + tamper rejection
    const replayState = {};
    const pathTap1 = generateNtag424SunTap({
      urlTemplate: 'https://loyalty.app/s/{PICC}/{CMAC}',
      uidHex: '04998877665544',
      counter: 10,
      sdmEncKeyHex: encKey,
      sdmMacKeyHex: macKey,
    });
    const pathTap2 = generateNtag424SunTap({
      urlTemplate: 'https://loyalty.app/s/{PICC}/{CMAC}',
      uidHex: '04998877665544',
      counter: 11,
      sdmEncKeyHex: encKey,
      sdmMacKeyHex: macKey,
    });
    assert.equal(verifyNtag424SunUrl(pathTap1.url, { sdmEncKeyHex: encKey, sdmMacKeyHex: macKey, replayState }).replayStatus, 'fresh_tap');
    assert.equal(verifyNtag424SunUrl(pathTap2.url, { sdmEncKeyHex: encKey, sdmMacKeyHex: macKey, replayState }).replayStatus, 'fresh_tap');
    assert.equal(verifyNtag424SunUrl(pathTap1.url, { sdmEncKeyHex: encKey, sdmMacKeyHex: macKey, replayState }).replayStatus, 'replay_blocked');
    const tamperedUrl = pathTap2.url.slice(0, -1) + (pathTap2.url.endsWith('0') ? '1' : '0');
    const vTampered = verifyNtag424SunUrl(tamperedUrl, { sdmEncKeyHex: encKey, sdmMacKeyHex: macKey, replayState });
    assert.equal(vTampered.cmacVerified, false);
    assert.equal(vTampered.replayStatus, 'invalid_mac');

    // Template guardrails
    assert.throws(() => buildNtag424SunTemplate({ urlTemplate: 'example.com/no-scheme?p={PICC}' }), /scheme/i);
    assert.throws(() => buildNtag424SunTemplate({ urlTemplate: 'https://example.com/?c={CMAC}&p={PICC}' }), /after/i);
    assert.throws(() => buildNtag424SunTemplate({ urlTemplate: 'https://example.com/?uid={UID}&c={CMAC}', sdmMetaReadKeyNo: 0x0E, macInputScope: 'empty_sv2' }), /Encrypted/i);
  });

  it('runs full hardware lifecycle (read, EV2 SUN provision, tap counter mirroring, key rotation 0xC4, EV2 writeNdef, JSON save/load & Tap Simulator)', async () => {
    const fsNode = await import('node:fs');
    const {
      MockNTAG424DNA, verifyNtag424SunUrl, ntag424GetCardUid, generateNtag424SunTap,
    } = await import('../js/desfire.js');

    const mock424 = new MockNTAG424DNA(parseHex('04 24 42 11 22 33 44'));
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(mock424));
    const mgr = new TagManager(drv);

    // 1. Factory read detects NTAG 424 DNA with SDM disabled and open E0EE access
    const initialTag = await mgr.readTag();
    assert.equal(initialTag.chip, 'NTAG 424 DNA');
    assert.equal(initialTag.desfire.ntag424.sdmEnabled, false);
    assert.equal(initialTag.desfire.ntag424.ndefFileSettings.accessCompact, 'E0EE');

    // 2. Provision Zero-Math SUN URL with Locked Write (00E0)
    const prov = await mgr.provisionNtag424SunTag({
      urlTemplate: 'https://loyalty.field532.dev/tap?p={PICC}&c={CMAC}',
      authKeyHex: '00000000000000000000000000000000',
      accessHex: '00E0',
      sdmMetaReadKeyNo: 0,
      sdmFileReadKeyNo: 0,
      macInputScope: 'dynamic_span',
    });
    assert.equal(prov.ok, true);
    assert.equal(prov.verifiedFileSettings.sdmEnabled, true);
    assert.equal(prov.verifiedFileSettings.accessCompact, '00E0');

    // 3. Consecutive reads yield genuine encrypted SUN URLs with incrementing counter (1 -> 2) & lossless JSON round-trip
    const replayMap = {};
    const tap1Tag = await mgr.readTag();
    const tap2Tag = await mgr.readTag();
    assert.equal(tap1Tag.password_protected, true);
    assert.equal(tap1Tag.desfire.ntag424.sdmEnabled, true);
    const v1 = verifyNtag424SunUrl(tap1Tag.records[0].full_uri, { replayState: replayMap });
    const v2 = verifyNtag424SunUrl(tap2Tag.records[0].full_uri, { replayState: replayMap });
    assert.equal(v1.cmacVerified, true);
    assert.equal(v1.counter, 1);
    assert.equal(v1.replayStatus, 'fresh_tap');
    assert.equal(v2.cmacVerified, true);
    assert.equal(v2.counter, 2);
    assert.equal(v2.replayStatus, 'fresh_tap');

    const jsonReloaded = importTagJson(exportTagJson(tap2Tag));
    assert.deepStrictEqual(jsonReloaded.desfire.ntag424, tap2Tag.desfire.ntag424);
    assert.deepStrictEqual(jsonReloaded.desfire.sun, tap2Tag.desfire.sun);

    // 4. Rotate Key #2 (Case 1 JAMCRC32) and Key #0 (Case 2 AuthKey), verify GetCardUID (0x51), and re-provision under custom keys
    const customK2 = 'A0A1A2A3A4A5A6A7A8A9AAABACADAEAF';
    const customK0 = 'B0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF';
    await mgr.rotateNtag424Key({
      keyNo: 2,
      oldKeyHex: '00000000000000000000000000000000',
      newKeyHex: customK2,
      keyVersion: 2,
      authKeyZeroHex: '00000000000000000000000000000000',
    });
    const rot0 = await mgr.rotateNtag424Key({
      keyNo: 0,
      oldKeyHex: '00000000000000000000000000000000',
      newKeyHex: customK0,
      keyVersion: 1,
      authKeyZeroHex: '00000000000000000000000000000000',
    });
    assert.equal(rot0.sessionInvalidated, true);

    const cardUidInfo = await ntag424GetCardUid(drv, 1, { keyNo: 0, keyHex: customK0 });
    assert.equal(cardUidInfo.uidCompact, '04244211223344');

    await mgr.provisionNtag424SunTag({
      urlTemplate: 'https://loyalty.field532.dev/tap?p={PICC}&c={CMAC}',
      authKeyHex: customK0,
      accessHex: '00E0',
      sdmMetaReadKeyNo: 2,
      sdmFileReadKeyNo: 2,
    });
    const customTapTag = await mgr.readTag();
    const vCustom = verifyNtag424SunUrl(customTapTag.records[0].full_uri, {
      sdmEncKeyHex: customK2,
      sdmMacKeyHex: customK2,
    });
    assert.equal(vCustom.cmacVerified, true);
    assert.equal(vCustom.counter, 1);

    // 5. Write-tab writeNdef onto 00E0 write-locked NTAG 424 DNA rejects missing/wrong key and succeeds with rotated ntag424KeyHex
    await assert.rejects(
      () => mgr.writeNdef([{ kind: 'uri', prefix: 'https://', uri: 'blocked.example' }]),
      /EV2 authentication/i,
    );
    await mgr.disableNtag424SdmTag({ authKeyHex: customK0, accessHex: '00E0' });
    const authedW = await mgr.writeNdef(
      [{ kind: 'uri', prefix: 'https://', uri: 'updated.field532.dev/welcome' }],
      { ntag424KeyHex: customK0 },
    );
    assert.equal(authedW.ev2_authed, true);
    const afterAuthedWrite = await mgr.readTag();
    assert.equal(afterAuthedWrite.records[0].full_uri, 'https://updated.field532.dev/welcome');
    assert.equal(afterAuthedWrite.password_protected, true);
    assert.equal(afterAuthedWrite.desfire.ntag424.sdmEnabled, false);

    // Reopen File 02 to factory E0EE free write
    await mgr.disableNtag424SdmTag({ authKeyHex: customK0, accessHex: 'E0EE' });
    const afterDisable = await mgr.readTag();
    assert.equal(afterDisable.desfire.ntag424.sdmEnabled, false);
    assert.equal(afterDisable.password_protected, false);
    await drv.disconnect();

    // 6. Live Type 4 CardEmulator SUN Tap Simulator APDU cycle (counter increments & re-encrypts on each tap)
    const simDrv = new PN532Driver();
    const simTransport = new MockPN532Transport(new MockNTAG215());
    await simDrv.connect(simTransport);
    const emu = new CardEmulator(simDrv);
    let simCtr = 10;
    const makeTap = (c) => generateNtag424SunTap({
      urlTemplate: 'https://sim.field532.dev/tap?p={PICC}&c={CMAC}',
      uidHex: '04112233445566',
      counter: c,
      sdmEncKeyHex: customK2,
      sdmMacKeyHex: customK2,
    });
    emu.ndefBytes = makeTap(simCtr).ndefBytes;
    emu.onTapComplete = () => {
      simCtr += 1;
      return makeTap(simCtr).ndefBytes;
    };
    const readEmulatedUri = () => {
      const st = { selected: null };
      assert.deepEqual(emu.handleApdu(parseHex('00A4040007D276000085010100'), st), new Uint8Array([0x90, 0x00]));
      assert.deepEqual(emu.handleApdu(parseHex('00A4000C02E104'), st), new Uint8Array([0x90, 0x00]));
      const r = emu.handleApdu(parseHex('00B0000060'), st);
      const body = r.slice(0, -2);
      const nlen = (body[0] << 8) | body[1];
      const recs = decodeRecords(body.slice(2, 2 + nlen));
      emu.ndefBytes = emu.onTapComplete();
      return recs[0].full_uri;
    };
    const simUrl1 = readEmulatedUri();
    const simUrl2 = readEmulatedUri();
    assert.notEqual(simUrl1, simUrl2);
    assert.equal(verifyNtag424SunUrl(simUrl1, { sdmEncKeyHex: customK2, sdmMacKeyHex: customK2 }).counter, 10);
    assert.equal(verifyNtag424SunUrl(simUrl2, { sdmEncKeyHex: customK2, sdmMacKeyHex: customK2 }).counter, 11);
    await simDrv.disconnect();

    // 7. UI Integrity: single consolidated Card #13 in Clone & Tools (zero duplicate NTAG 424 cards) & Read-tab bridge
    const html = fsNode.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const card13Matches = html.match(/toggleCloneCard\('clone_ntag424'\)/g) || [];
    assert.equal(card13Matches.length, 1, 'Expected exactly one consolidated NTAG 424 DNA card in Clone & Tools');
    assert.ok(html.includes('provisionNtag424Action()'));
    assert.ok(html.includes('generateNtag424TestUrl()'));
    assert.ok(html.includes('verifyNtag424UrlAction()'));
    assert.ok(html.includes('toggleNtag424TapSimulator()'));
    assert.ok(html.includes('openTagInNtag424Lab()'));
  });
});

describe('Suite 34: Multi-Platform Memory Explorer (Type 4 / NTAG 424 DNA SDM, Type 3 FeliCa, RTD U/T/Sp/Crypto, CFG0 Mirror & Multi-Tag Isolation)', () => {
  it('decodes Type 4 E103 23B CC, File 02h NLEN + NDEF + NTAG 424 DNA SDM byte spans, and 0xF5 FileSettings registers bit-by-bit', async () => {
    const { MockNTAG424DNA } = await import('../js/desfire.js');
    const { buildStructuredMemorySections, describeStructuredMemoryByte } = await import('../js/memdocs.js');

    const mock424 = new MockNTAG424DNA(parseHex('04 24 42 AA BB CC DD'));
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(mock424));
    const mgr = new TagManager(drv);

    await mgr.provisionNtag424SunTag({
      urlTemplate: 'https://loyalty.field532.dev/tap?p={PICC}&c={CMAC}',
      authKeyHex: '00000000000000000000000000000000',
      accessHex: '00E0',
      sdmMetaReadKeyNo: 0,
      sdmFileReadKeyNo: 0,
      macInputScope: 'dynamic_span',
    });

    const tag424 = await mgr.readTag();
    await drv.disconnect();

    // Verify full 23-byte E103 CC read on NTAG 424 DNA (includes 0x05 E105 Proprietary File Control TLV)
    assert.equal(parseHex(tag424.cc_hex).length, 23);

    const secs = buildStructuredMemorySections(tag424);
    assert.deepEqual(secs.map((s) => s.id), ['t4_cc', 't4_ndef', 't4_fsettings']);

    // 1. E103 CC inspection (CCLEN=23, MappingVersion v2.0 bits, E104 TLV, E105 Proprietary TLV)
    const ccLenDoc = describeStructuredMemoryByte(tag424, 't4_cc', 0, 1);
    assert.ok(ccLenDoc.byteDesc.includes('23 bytes'));
    const ccVerDoc = describeStructuredMemoryByte(tag424, 't4_cc', 0, 2);
    assert.equal(ccVerDoc.bits.length, 2);
    assert.ok(ccVerDoc.byteDesc.includes('2.0'));
    const propTlvDoc = describeStructuredMemoryByte(tag424, 't4_cc', 1, 1); // offset 17 -> E105 FID MSB
    assert.ok(propTlvDoc.byteDesc.includes('E105'));

    // 2. File 02h (E104): NLEN (+0..+1), NDEF Header (+2), URI Prefix 0x04 = "https://" (+6), PICCDataOffset, MAC Input, and SDMMACOffset
    const sdm = tag424.desfire.ntag424.ndefFileSettings.sdm;
    const ndefSec = secs.find((s) => s.id === 't4_ndef');
    assert.equal(ndefSec.sdmSpans.length, 3); // PICCData, MAC Input, SDMMAC

    const nlenDoc = describeStructuredMemoryByte(tag424, 't4_ndef', 0, 1);
    assert.ok(nlenDoc.byteName.includes('NLEN'));
    assert.equal(nlenDoc.offsetBadge, 'File 02h +1 (0x01)');

    const hdrDoc = describeStructuredMemoryByte(tag424, 't4_ndef', 0, 2);
    assert.ok(hdrDoc.byteName.includes('NDEF Header'));
    assert.equal(hdrDoc.bits.length, 6);

    const pfxDoc = describeStructuredMemoryByte(tag424, 't4_ndef', 0, 6);
    assert.ok(pfxDoc.byteName.includes('URI Identifier Code'));
    assert.ok(pfxDoc.byteDesc.includes('https://'));

    const piccRow = Math.floor(sdm.piccDataOffset / 16);
    const piccCol = sdm.piccDataOffset % 16;
    const piccDoc = describeStructuredMemoryByte(tag424, 't4_ndef', piccRow, piccCol);
    assert.ok(piccDoc.byteName.includes('SDM PICCData'));
    assert.ok(piccDoc.byteDesc.includes('Encrypted PICCData Mirror [0/32]'));

    const sepOff = sdm.piccDataOffset + 32; // '&c=' static signed bytes inside SDMMACInputOffset..SDMMACOffset
    const sepDoc = describeStructuredMemoryByte(tag424, 't4_ndef', Math.floor(sepOff / 16), sepOff % 16);
    assert.ok(sepDoc.byteName.includes('SDM MAC Input'));
    assert.ok(sepDoc.byteDesc.includes('Authenticated by NTAG 424 DNA SDMMAC'));

    const macDoc = describeStructuredMemoryByte(tag424, 't4_ndef', Math.floor(sdm.sdmMacOffset / 16), sdm.sdmMacOffset % 16);
    assert.ok(macDoc.byteName.includes('SDM SDMMAC'));
    assert.ok(macDoc.byteDesc.includes('Truncated CMACt Mirror [0/16]'));

    // 3. 0xF5 FileSettings register inspection (FileOption SDM bit, AccessRights nibbles, SDMOptions 6 bit-rows, 24-bit LE offsets)
    const fOptDoc = describeStructuredMemoryByte(tag424, 't4_fsettings', 0, 1);
    assert.ok(fOptDoc.bits.some((b) => b.name === 'SDM_EN' && b.active));
    const acc1Doc = describeStructuredMemoryByte(tag424, 't4_fsettings', 0, 3);
    assert.ok(acc1Doc.byteDesc.includes('Read=Free (0xE)') && acc1Doc.byteDesc.includes('Write=Key #0'));
    const sdmOptDoc = describeStructuredMemoryByte(tag424, 't4_fsettings', 0, 7);
    assert.equal(sdmOptDoc.bits.length, 6);
    const piccOffRegDoc = describeStructuredMemoryByte(tag424, 't4_fsettings', 0, 10);
    assert.ok(piccOffRegDoc.byteName.includes('PICCDataOffset[0]'));
  });

  it('decodes Type 3 FeliCa IDm/PMm timing bits, Block 00 AIB checksum validation, NDEF blocks & Service 0x090F transit blocks', async () => {
    const { buildStructuredMemorySections, describeStructuredMemoryByte } = await import('../js/memdocs.js');

    const ndefBytes = encodeRecords([{ kind: 'text', lang: 'en', encoding: 'utf-8', text: 'FeliCa!' }]);
    const blk1 = new Uint8Array(16);
    blk1.set(ndefBytes, 0);
    const aib = new Uint8Array([0x10, 0x04, 0x01, 0x00, 0x0D, 0, 0, 0, 0, 0x00, 0x01, 0x00, 0x00, ndefBytes.length, 0, 0]);
    let chk = 0;
    for (let i = 0; i < 14; i++) chk = (chk + aib[i]) & 0xFFFF;
    aib[14] = (chk >>> 8) & 0xFF;
    aib[15] = chk & 0xFF;

    // Suica 0x090F block: Date 2026-12-11 -> ((26 << 9) | (12 << 5) | 11) = 0x358B, Balance 1450 JPY -> LE 0xAA 0x05
    const transitBlk = parseHex('16 01 00 02 35 8B 01 02 03 04 AA 05 00 00 2A 00');

    const felicaTag = {
      protocol: 'FeliCa (212 kbps)',
      family: 'type3',
      chip: 'NFC Forum Type 3 (FeliCa)',
      uid: '01 FE 11 22 33 44 55 66',
      uid_compact: '01FE112233445566',
      cc_hex: fmtHex(aib),
      ndef_hex: fmtHex(ndefBytes),
      records: decodeRecords(ndefBytes),
      pages: [],
      sectors: [],
      felica: {
        idm: '01 FE 11 22 33 44 55 66',
        pmm: '00 F1 FF FF FF FF FF FF',
        polling_system_code: '12FC',
        attribute_block_hex: fmtHex(aib),
        ndef_blocks: [{ block: 1, hex: fmtHex(blk1), ascii: '................' }],
        services: { '090F': [{ block: 0, hex: fmtHex(transitBlk), ascii: '................' }] },
      },
    };

    const secs = buildStructuredMemorySections(felicaTag);
    assert.deepEqual(secs.map((s) => s.id), ['t3_id', 't3_ndef', 't3_svc_090F']);

    const icDoc = describeStructuredMemoryByte(felicaTag, 't3_id', 0, 9);
    assert.ok(icDoc.byteDesc.includes('FeliCa Lite-S'));
    const pmmTimeDoc = describeStructuredMemoryByte(felicaTag, 't3_id', 0, 10);
    assert.equal(pmmTimeDoc.bits.length, 3);

    const aibChkDoc = describeStructuredMemoryByte(felicaTag, 't3_ndef', 0, 14);
    assert.ok(aibChkDoc.byteDesc.includes('VALID OK'));

    // Corrupt AIB checksum -> detects MISMATCH FAIL
    const badAib = new Uint8Array(aib);
    badAib[15] ^= 0x01;
    const badTag = { ...felicaTag, felica: { ...felicaTag.felica, attribute_block_hex: fmtHex(badAib) } };
    assert.ok(describeStructuredMemoryByte(badTag, 't3_ndef', 0, 15).byteDesc.includes('MISMATCH FAIL'));

    // Block 01 NDEF Type ('T' at +3), Text Status byte (+4), & trailing pad byte (+15)
    const txtTypeDoc = describeStructuredMemoryByte(felicaTag, 't3_ndef', 1, 3);
    assert.ok(txtTypeDoc.byteName.includes('Type String[0]'));
    const txtStatusDoc = describeStructuredMemoryByte(felicaTag, 't3_ndef', 1, 4);
    assert.ok(txtStatusDoc.byteName.includes('Text Status Byte'));
    assert.equal(txtStatusDoc.bits.length, 3);
    const padDoc = describeStructuredMemoryByte(felicaTag, 't3_ndef', 1, 15);
    assert.ok(padDoc.byteName.includes('Padding Byte'));

    // Service 0x090F transit date & Yen balance
    const dateDoc = describeStructuredMemoryByte(felicaTag, 't3_svc_090F', 0, 4);
    assert.ok(dateDoc.byteDesc.includes('2026-12-11'));
    const yenDoc = describeStructuredMemoryByte(felicaTag, 't3_svc_090F', 0, 10);
    assert.ok(yenDoc.byteDesc.includes('1450 JPY'));
  });

  it('decodes RTD Sp / field532:crypto payloads, NTAG21x CFG0 ASCII UID+Counter mirror spans, and isolates Multi-Tag / Smartcard visibility', async () => {
    const fsNode = await import('node:fs');
    const {
      describeType2Byte, describeType2PageRole, getActiveType2MirrorLayout, buildStructuredMemorySections,
    } = await import('../js/memdocs.js');

    // 1. NTAG213 with Smart Poster + field532:crypto AND active CFG0 UID+Counter ASCII Mirror (MIRROR_CONF=3 at Page 7 Byte 1)
    const recs = [
      { kind: 'smart_poster', uri: 'https://field532.dev/u?m=00000000000000x000000', title: 'Tap', lang: 'en', action: '0' },
      { kind: 'f532_crypto', card_type: 'public_key', alg: 'ed25519', password_protected: true, key_id: 'AABBCCDD', label: 'K1', data_hex: '11223344' },
    ];
    const tlv = wrapNdefTlv(encodeRecords(recs));
    const pages = [];
    const totalBytes = new Uint8Array(45 * 4);
    totalBytes.set([0x04, 0x11, 0x22, 0xBB, 0x33, 0x44, 0x55, 0x66, 0x00, 0x48, 0x00, 0x00, 0xE1, 0x10, 0x12, 0x00], 0);
    totalBytes.set(tlv.subarray(0, Math.min(tlv.length, 36 * 4)), 16);
    // NTAG213 CFG0 is Page 41: MIRROR_CONF=3 (bits 7:6 = 11), MIRROR_BYTE=1 (bits 5:4 = 01) -> 0xD0, MIRROR_PAGE=7, AUTH0=0xFF
    totalBytes.set([0xD0, 0x00, 0x07, 0xFF], 41 * 4);
    for (let p = 0; p < 45; p++) {
      const sl = totalBytes.subarray(p * 4, p * 4 + 4);
      const region = p <= 1 ? 'uid' : (p === 2 || p === 40 ? 'lock' : (p === 3 ? 'cc' : (p <= 39 ? 'user' : 'config')));
      pages.push({ page: p, hex: fmtHex(sl), ascii: '....', region });
    }
    const t2Tag = { chip: 'NTAG213', family: 'type2', pages, records: recs, used_bytes: tlv.length };

    const mirror = getActiveType2MirrorLayout(t2Tag);
    assert.ok(mirror);
    assert.equal(mirror.mirrorConf, 3);
    assert.equal(mirror.startUserOff, 13); // (7 - 4) * 4 + 1
    assert.equal(mirror.totalLen, 21);     // 14B UID + 1B 'x' + 6B Counter
    assert.equal(describeType2PageRole(t2Tag, 7, 'user'), 'user · UID+Ctr');

    const mirroredByteDoc = describeType2Byte(t2Tag, 7, 1);
    assert.equal(mirroredByteDoc.offsetBadge, 'User +13 (0x0D)');
    assert.ok(mirroredByteDoc.byteName.includes('UID Mirror'));
    assert.ok(mirroredByteDoc.title.includes('Smart Poster ->'));

    // Find field532:crypto Flags byte inside the TLV stream and confirm PWD_PROT bitfield decoding
    let foundCryptoFlags = false;
    for (let uOff = 0; uOff < tlv.length; uOff++) {
      const pg = 4 + Math.floor(uOff / 4);
      const bi = uOff % 4;
      const doc = describeType2Byte(t2Tag, pg, bi);
      if (doc.title.includes('Field532 Crypto Security Flags')) {
        foundCryptoFlags = true;
        assert.ok(doc.bits.some((b) => b.name === 'PWD_PROT' && b.active));
        break;
      }
    }
    assert.equal(foundCryptoFlags, true, 'Expected Field532 Crypto Security Flags byte to decode in Memory Explorer');

    // 2. Multi-Tag & Non-Memory Smartcard Isolation:
    // Memory Explorer structured sections must be EMPTY for null, Type 2 (uses pages), MIFARE Classic (uses sectors),
    // virtual NDEF profiles, EMV cards, FIDO2 YubiKeys, PIV, ePassports, bare non-NDEF DESFire, and 0-block FeliCa
    assert.deepEqual(buildStructuredMemorySections(null), []);
    assert.deepEqual(buildStructuredMemorySections(t2Tag), []);
    assert.deepEqual(buildStructuredMemorySections({ family: 'mifare_classic', sectors: [{ sector: 0, authed: true, blocks: [] }] }), []);
    assert.deepEqual(buildStructuredMemorySections({ family: 'ndef', protocol: 'NDEF', ndef_hex: 'D1 01 05 54 02 65 6E 48 69' }), []);
    assert.deepEqual(buildStructuredMemorySections({ family: 'type4', chip: 'Contactless EMV / Smart Card', emv: { apps: [{ aid: 'A0000000031010' }] }, pages: [], sectors: [] }), []);
    assert.deepEqual(buildStructuredMemorySections({ family: 'type4', chip: 'Yubico YubiKey 5 NFC', security_card: { fido2: { versions: ['FIDO_2_0'] } }, pages: [], sectors: [] }), []);
    assert.deepEqual(buildStructuredMemorySections({ family: 'desfire', chip: 'MIFARE DESFire EV2 4K', desfire: { chip: 'MIFARE DESFire EV2 4K', applications: [] }, pages: [], sectors: [] }), []);
    assert.deepEqual(buildStructuredMemorySections({ family: 'type3', protocol: 'FeliCa (212 kbps)', felica: { idm: '01 02 03 04 05 06 07 08', ndef_blocks: [] }, pages: [], sectors: [] }), []);

    // 3. UI & Multi-Tag Guard Audit in index.html & js/app.js
    const html = fsNode.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const appJs = fsNode.readFileSync(new URL('../js/app.js', import.meta.url), 'utf8');
    assert.ok(html.includes('x-show="hasMemoryExplorer(lastTag)"'));
    assert.ok(html.includes('structuredMemorySections(lastTag)'));
    assert.ok(html.includes('inspectNtag424FileOffset(sp.offset, true)'));
    assert.ok(html.includes('inspectNtag424SdmStart()'));
    assert.ok(appJs.includes('this._activateReadTag(null, { multiTargets: found })'));
  });
});

describe('Suite 35: NTAG 424 DNA End-to-End Workflows (Auto-SDM Clear on Static Write, Clone EV2 Key, GetCardUID 0x51 & UI/README Guards)', () => {
  it('auto-clears active SDM mirroring when writing static NDEF via writeNdef (both 00E0 EV2 and E0EE open modes) and supports cloneTag + readNtag424CardUid', async () => {
    const { MockNTAG424DNA } = await import('../js/desfire.js');

    const customK0 = 'B0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF';
    const mock424 = new MockNTAG424DNA(parseHex('04 24 42 77 88 99 AA'));
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(mock424));
    const mgr = new TagManager(drv);

    // Rotate K0 to customK0 and provision locked 00E0 SUN URL
    await mgr.rotateNtag424Key({
      keyNo: 0,
      oldKeyHex: '00000000000000000000000000000000',
      newKeyHex: customK0,
      keyVersion: 1,
      authKeyZeroHex: '00000000000000000000000000000000',
    });
    await mgr.provisionNtag424SunTag({
      urlTemplate: 'https://loyalty.field532.dev/tap?p={PICC}&c={CMAC}',
      authKeyHex: customK0,
      accessHex: '00E0',
      sdmMetaReadKeyNo: 0,
      sdmFileReadKeyNo: 0,
    });

    // 1. readNtag424CardUid (0x51) recovers real 7B UID over CommMode.Full
    const uidRes = await mgr.readNtag424CardUid({ keyNo: 0, keyHex: customK0 });
    assert.equal(uidRes.uidCompact, '042442778899AA');

    // 2. Writing a long static NDEF URL onto an active-SDM 00E0 NTAG 424 DNA automatically clears SDM so bytes 25..75 are NOT overwritten on tap!
    const longStaticUrl = 'exchange.field532.dev/static-welcome-page-without-any-sun-mirroring-corruption';
    const wLocked = await mgr.writeNdef(
      [{ kind: 'uri', prefix: 'https://', uri: longStaticUrl }],
      { ntag424KeyHex: customK0 },
    );
    assert.equal(wLocked.ev2_authed, true);
    assert.equal(wLocked.sdm_cleared, true);
    const readStatic1 = await mgr.readTag();
    assert.equal(readStatic1.desfire.ntag424.sdmEnabled, false);
    assert.equal(readStatic1.desfire.ntag424.ndefFileSettings.accessCompact, '00E0');
    assert.equal(readStatic1.records[0].full_uri, `https://${longStaticUrl}`);

    // 3. Provision E0EE (Open Write) SUN URL, then write static NDEF via plain ISO UPDATE BINARY -> also clears SDM automatically!
    await mgr.provisionNtag424SunTag({
      urlTemplate: 'https://loyalty.field532.dev/tap?p={PICC}&c={CMAC}',
      authKeyHex: customK0,
      accessHex: 'E0EE',
      sdmMetaReadKeyNo: 1,
      sdmFileReadKeyNo: 1,
    });
    const wOpen = await mgr.writeNdef(
      [{ kind: 'uri', prefix: 'https://', uri: longStaticUrl }],
      { ntag424KeyHex: customK0 },
    );
    assert.equal(wOpen.sdm_cleared, true);
    const readStatic2 = await mgr.readTag();
    assert.equal(readStatic2.desfire.ntag424.sdmEnabled, false);
    assert.equal(readStatic2.records[0].full_uri, `https://${longStaticUrl}`);

    // 4. cloneTag forwards ntag424KeyHex onto a 00E0 write-protected NTAG 424 DNA target
    await mgr.disableNtag424SdmTag({ authKeyHex: customK0, accessHex: '00E0' });
    const cloneRes = await mgr.cloneTag(
      { chip: 'NTAG213', records: [{ kind: 'text', lang: 'en', text: 'Cloned onto 00E0 424' }] },
      { mode: 'ndef', ntag424KeyHex: customK0 },
    );
    assert.equal(cloneRes.ev2_authed, true);
    const afterClone = await mgr.readTag();
    assert.equal(afterClone.records[0].text, 'Cloned onto 00E0 424');
    await drv.disconnect();
  });

  it('verifies Read/Write/Clone NTAG 424 DNA UI guards and README synchronization', async () => {
    const fsNode = await import('node:fs');
    const html = fsNode.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const appJs = fsNode.readFileSync(new URL('../js/app.js', import.meta.url), 'utf8');
    const readme = fsNode.readFileSync(new URL('../README.md', import.meta.url), 'utf8');

    assert.ok(!html.includes('JSON.stringify(s.params)'), 'Raw JSON.stringify SUN dump must be replaced with structured live SUN readout');
    assert.ok(!html.includes('Password (AUTH0=<span'), 'Protection pill must use context-aware readTagProtectionLabel');
    assert.ok(html.includes('readTagProtectionLabel(lastTag)'));
    assert.ok(html.includes('ntag424KeyVersionsSummary(lastTag)'));
    assert.ok(html.includes('readSunPreview(lastTag)'));
    assert.ok(html.includes('<option value="256">NTAG 424 DNA (256B File 02)</option>'));
    assert.ok(html.includes('writeHasSunPlaceholders()'));
    assert.ok(html.includes('openWriteRecordInSunProvisioner()'));
    assert.ok(html.includes('readNtag424RealUidAction()'));
    assert.ok(appJs.includes('readTagProtectionLabel(tag)'));
    assert.ok(readme.includes('NTAG 424 DNA SUN Offsets, Endianness & Static Overwrites'));
    assert.ok(readme.includes('GetCardUID 0x51'));
  });
});

describe('Suite 36: Complete NTAG 223 DNA / NTAG 224 DNA (and StatusDetect) Crypto, Auth, SUN Provisioner, Memory Explorer & UI', () => {
  it('verifies official NXP AN12998, AN12999 & NT2H2421S0 test vectors (SUN-CMAC, 48B secp192r1 signature, 0x1A AES-128 mutual auth, reversed keys & capacitive pF)', async () => {
    // 1. GET_VERSION (0x60) silicon identification across all 4 variants
    assert.equal(identifyNtag22xFromVersion(parseHex('00 04 04 02 04 00 0F 03')), 'NTAG 223 DNA');
    assert.equal(identifyNtag22xFromVersion(parseHex('00 04 04 08 04 00 0F 03')), 'NTAG 223 DNA StatusDetect');
    assert.equal(identifyNtag22xFromVersion(parseHex('00 04 04 02 05 00 10 03')), 'NTAG 224 DNA');
    assert.equal(identifyNtag22xFromVersion(parseHex('00 04 04 08 05 00 10 03')), 'NTAG 224 DNA StatusDetect');

    // 2. Reversed-byte 4-page AES-128 key encoding (K[15]..K[00] per NT2H2421S0 Tables 24-25 & 28-29)
    const demoKey = '000102030405060708090A0B0C0D0E0F';
    const keyPages = encodeNtag22xKeyPages(demoKey);
    assert.equal(fmtHex(keyPages[0]), '0F 0E 0D 0C');
    assert.equal(fmtHex(keyPages[1]), '0B 0A 09 08');
    assert.equal(fmtHex(keyPages[2]), '07 06 05 04');
    assert.equal(fmtHex(keyPages[3]), '03 02 01 00');
    assert.equal(fmtHex(decodeNtag22xKeyPages(...keyPages)).replace(/\s+/g, ''), demoKey);

    // 3. Official AN12998 Figure 2 & Figure 5 SUN-CMAC vector (UID=04AA2BD2335780, Ctr=000001, Key=00..00)
    const fig5Vec = computeNtag22xSunCmac({
      uidHex: '04AA2BD2335780',
      counter: 1,
      sunKeyHex: NTAG22X_ZERO_KEY_HEX,
    });
    assert.equal(fig5Vec.dynamicSunHex, '04AA2BD2335780000001');
    assert.equal(fig5Vec.sunCmacHex, 'B188AC6F69140B92');

    // 3b. Official AN12998 Section 5.3.2 Table 2 SUN-CMAC vector (UID=04C767F2066180, Ctr=000003, Key=00..00)
    const tab2Vec = computeNtag22xSunCmac({
      uidHex: '04C767F2066180',
      counter: 3,
      sunKeyHex: NTAG22X_ZERO_KEY_HEX,
    });
    assert.equal(tab2Vec.fullCmacHex, '4837F3791479D73D09FE865947213988');
    assert.equal(tab2Vec.sunCmacHex, '3779793DFE592188');

    // 4. Official NT2H2421S0 Table 23 15-byte StatusDetect DynamicSUNData suffix
    const cmacSd = computeNtag22xSunCmac({
      uidHex: '04AA2BD2335780',
      counter: 3,
      ttAscii: 'CO00000000',
      sunKeyHex: demoKey,
    });
    assert.equal(cmacSd.dynamicSunHex, '04AA2BD23357800000033F00000000');

    // 5. Official AN12998 Figure 1 Auto-Offset vector: https://ntag.nxp.com/22x?m={UID}x{CTR}x{CMAC} with Factory Lock TLV
    const tplVec = buildNtag22xSunTemplate({
      urlTemplate: 'https://ntag.nxp.com/22x?m={UID}x{CTR}x{CMAC}',
      chip: 'NTAG 223 DNA',
      prependLockTlv: true,
    });
    assert.equal(tplVec.mirrorPage, 0x0B);
    assert.equal(tplVec.mirrorByte, 3);
    assert.equal(tplVec.cfg0Bytes[0], 0x98); // Bit 7 MIRROR_EN=1, Bits 4:3 MIRROR_BYTE=3

    // 6. Official AN12998 Table 6 48-byte secp192r1 NXP Originality Signature verification
    const sigOk = verifyNxpOriginalitySignature(parseHex(AN12998_DEMO_UID_HEX), parseHex(AN12998_DEMO_SIG48_HEX));
    assert.equal(sigOk.verified, true);
    assert.equal(sigOk.curve, 'secp192r1');
    const badSig = parseHex(AN12998_DEMO_SIG48_HEX);
    badSig[10] ^= 0x01;
    assert.equal(verifyNxpOriginalitySignature(parseHex(AN12998_DEMO_UID_HEX), badSig).verified, false);

    // 7. Official AN12998 Section 7.2 Table 5 3-pass AES-128 mutual auth (0x1A 0x00, IV=0) & SV2 session key
    const mock224 = new MockNTAG22xDNA('224', {
      aesKeyHex: NTAG22X_ZERO_KEY_HEX,
      fixedRndBHex: '629FB1507560F896DA308E90E1C16894',
    });
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(mock224));
    const tList = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 500);
    const authRes = await ntag224AuthAes(drv, tList[0].tg, NTAG22X_ZERO_KEY_HEX, {
      rndAOverride: '06B56B43FF20100549D4BB8609B1FAE7',
    });
    assert.equal(authRes.authenticated, true);
    assert.equal(authRes.sesAuthMacKeyHex, 'ED03090FB065B64E512F50AB9B4DD317');
    await drv.disconnect();

    // 8. Official AN12999 Section 4.4.6 capacitive StatusDetect pF calculation (88 40 00 7E 33 -> 4.357 pF)
    const ctt = decodeNtag22xTtStatus(parseHex('88 40 00 7E 33'));
    assert.equal(ctt.mode, 'capacitive');
    assert.equal(ctt.intact, true);
    assert.equal(ctt.mirrorAscii, 'CC7E004088');
    assert.equal(ctt.capacitive.counterValue2Ext, 504);
    assert.equal(ctt.capacitive.capacitancePf, 4.358);
  });

  it('runs full TagManager lifecycle on NTAG 223 DNA StatusDetect (PWD_AUTH, 49B SUN+TT, permanent STORE_TT_STATUS latch & Lab #15 0xA4)', async () => {
    const mock = new MockNTAG22xDNA('223_sd');
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(mock));
    const mgr = new TagManager(drv);

    const initial = await mgr.readTag();
    assert.equal(initial.chip, 'NTAG 223 DNA StatusDetect');
    assert.equal(initial.user_bytes, 144);
    assert.equal(initial.pages.length, 60);
    assert.equal(initial.signature_verified, true);
    assert.equal(initial.signature_curve, 'secp192r1');
    assert.equal(initial.tamper_status.intact, true);

    const customSunKey = 'A0A1A2A3A4A5A6A7A8A9AAABACADAEAF';
    const prov = await mgr.provisionNtag22xSunTag({
      urlTemplate: 'https://seal.field532.dev/v?m={UID}x{CTR}x{TT}x{CMAC}',
      prependLockTlv: true,
      newSunKeyHex: customSunKey,
      newPasswordHex: 'CAFEBABE',
      newPackHex: '5320',
      auth0: 4,
      protectRead: false,
      storeTtStatus: true,
    });
    assert.equal(prov.chip, 'NTAG 223 DNA StatusDetect');
    assert.equal(prov.mirrorLen, 49);

    // Physical loop opens in RF field -> live='O' and stored latches permanently to 'O' (OO00000000)
    mock.setTamperOpen(true);
    const tap1 = await mgr.readTag();
    assert.equal(tap1.tlv_layout.has_lock_control, true);
    assert.equal(tap1.tlv_layout.lock_control_hex, '01 03 A0 0C 34');
    assert.equal(tap1.tamper_status.intact, false);
    const replayMap = {};
    const v1 = verifyNtag22xSunUrl(tap1.records[0].full_uri, {
      sunKeyHex: customSunKey,
      replayState: replayMap,
      updateReplayState: true,
    });
    assert.equal(v1.cmacVerified, true);
    assert.equal(v1.statusDetect, true);
    assert.equal(v1.ttAscii, 'OO00000000');
    assert.equal(v1.replayStatus, 'fresh_tap');

    // Attacker reseals wire -> live='C', but STORE_TT_STATUS keeps stored='O' (OC00000000 -> everOpened=true!)
    mock.setTamperOpen(false);
    const tap2 = await mgr.readTag();
    const v2 = verifyNtag22xSunUrl(tap2.records[0].full_uri, {
      sunKeyHex: customSunKey,
      replayState: replayMap,
      updateReplayState: true,
    });
    assert.equal(v2.cmacVerified, true);
    assert.equal(v2.ttAscii, 'OC00000000');
    assert.equal(v2.ttDecoded.everOpened, true);
    assert.equal(v2.ttDecoded.intact, false);
    assert.ok(v2.counter > v1.counter);

    // Replaying tap1 URL is blocked by monotonic counter tracking
    const replayCheck = verifyNtag22xSunUrl(tap1.records[0].full_uri, {
      sunKeyHex: customSunKey,
      replayState: replayMap,
      updateReplayState: true,
    });
    assert.equal(replayCheck.replayStatus, 'replay_blocked');

    // Lab #15 readTagTamperStatus decodes 5-byte StatusDetect response
    const lab15 = await readTagTamperStatus(drv);
    assert.equal(lab15.chip, 'NTAG 223 DNA StatusDetect');
    assert.equal(lab15.intact, false);
    assert.equal(lab15.statusDetect.mirrorAscii, 'OC00000000');
    await drv.disconnect();
  });

  it('runs full TagManager lifecycle on NTAG 224 DNA StatusDetect (0x1A AES-128 auth, key locks, auto-MIRROR_EN clear on static write & clone)', async () => {
    const mock = new MockNTAG22xDNA('224_sd');
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(mock));
    const mgr = new TagManager(drv);

    const customSunKey = '11223344556677889900AABBCCDDEEFF';
    const customAesKey = 'FFEEDDCCBBAA00998877665544332211';

    const prov = await mgr.provisionNtag22xSunTag({
      urlTemplate: 'https://auth224.field532.dev/t?s={UID}x{CTR}x{CMAC}',
      prependLockTlv: true,
      newSunKeyHex: customSunKey,
      newAesKeyHex: customAesKey,
      auth0: 4,
      protectRead: false,
      lockSunKey: true,
    });
    assert.equal(prov.chip, 'NTAG 224 DNA StatusDetect');
    assert.equal(prov.mirrorLen, 49); // Auto-upgraded {UID}x{CTR}x{CMAC} -> {UID}x{CTR}x{TT}x{CMAC} on SD silicon!
    assert.equal(prov.keyCfgLocked, true);

    // Standalone 0x1A mutual auth test passes with customAesKey and rejects wrong key
    const authOk = await mgr.testNtag224AesAuth({ keyHex: customAesKey });
    assert.equal(authOk.authenticated, true);
    await assert.rejects(() => mgr.testNtag224AesAuth({ keyHex: NTAG22X_ZERO_KEY_HEX }));

    // Unauthenticated phone tap reads 208B tag, verifies Lock TLV E0 0A 44, and write-only key pages read as 00 00 00 00
    const tapped = await mgr.readTag();
    assert.equal(tapped.user_bytes, 208);
    assert.equal(tapped.pages.length, 76);
    assert.equal(tapped.tlv_layout.lock_control_hex, '01 03 E0 0A 44');
    assert.equal(tapped.ntag22x.sunKeyLocked, true);
    assert.equal(tapped.pages[0x40].hex, '00 00 00 00');
    assert.equal(tapped.pages[0x44].hex, '00 00 00 00');
    const ver = verifyNtag22xSunUrl(tapped.records[0].full_uri, { sunKeyHex: customSunKey });
    assert.equal(ver.cmacVerified, true);

    // Locked SUNCMAC_KEY rejects overwrite attempts
    await assert.rejects(() => mgr.provisionNtag22xSunTag({
      urlTemplate: 'https://auth224.field532.dev/t?s={UID}x{CTR}x{TT}x{CMAC}',
      currentAesKeyHex: customAesKey,
      newSunKeyHex: NTAG22X_ZERO_KEY_HEX,
    }));

    // Unauthenticated static writeNdef fails (AUTH0=4), while authenticated writeNdef succeeds and auto-clears MIRROR_EN!
    await assert.rejects(() => mgr.writeNdef([{ kind: 'uri', prefix: 'https://', uri: 'static.field532.dev/clean' }]));
    const staticWrite = await mgr.writeNdef(
      [{ kind: 'uri', prefix: 'https://', uri: 'static.field532.dev/clean-payload-over-previous-mirror-area' }],
      { ntag224KeyHex: customAesKey },
    );
    assert.equal(staticWrite.mirror_cleared, true);

    const afterStatic = await mgr.readTag();
    assert.equal(afterStatic.ntag22x.mirrorEnabled, false);
    assert.equal(afterStatic.records[0].full_uri, 'https://static.field532.dev/clean-payload-over-previous-mirror-area');

    // Clone onto AUTH0-protected NTAG 224 DNA succeeds when ntag224KeyHex is supplied
    const cloneRes = await mgr.cloneTag(
      { chip: 'NTAG213', records: [{ kind: 'text', lang: 'en', text: 'Cloned onto AES-protected NTAG 224 DNA' }] },
      { mode: 'ndef', ntag224KeyHex: customAesKey },
    );
    assert.equal(cloneRes.chip, 'NTAG 224 DNA StatusDetect');
    const afterClone = await mgr.readTag();
    assert.equal(afterClone.records[0].text, 'Cloned onto AES-protected NTAG 224 DNA');
    await drv.disconnect();
  });

  it('round-trips NTAG 223/224 DNA across Lossless JSON, Flipper .nfc, Raw .bin (240B/304B) and bit-level Memory Explorer', async () => {
    const mock = new MockNTAG22xDNA('224');
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(mock));
    const mgr = new TagManager(drv);

    await mgr.provisionNtag22xSunTag({
      urlTemplate: 'https://mem.field532.dev/u?m={UID}x{CTR}x{CMAC}',
      auth0: 16,
    });
    const tag = await mgr.readTag();
    await drv.disconnect();

    // 1. Lossless JSON round-trip
    const fromJson = importTagJson(exportTagJson(tag));
    assert.equal(fromJson.chip, 'NTAG 224 DNA');
    assert.equal(fromJson.ntag22x.mirrorEnabled, true);
    assert.equal(fromJson.ntag22x.mirrorLen, 38);

    // 2. Flipper .nfc round-trip (76 pages)
    const flpText = exportFlipperNfc(tag);
    assert.ok(flpText.includes('Pages total: 76'));
    const fromFlp = importFlipperNfc(flpText);
    assert.equal(fromFlp.chip, 'NTAG 224 DNA');
    assert.equal(fromFlp.user_bytes, 208);
    assert.equal(fromFlp.ntag22x.mirrorEnabled, true);

    // 3. Raw binary .bin round-trip (304B = 76p NTAG 224 DNA; 240B = 60p NTAG 223 DNA)
    const raw304 = exportRawBinary(tag);
    assert.equal(raw304.length, 304);
    const fromBin304 = importRawBinary(raw304, 'ntag224.bin');
    assert.equal(fromBin304.chip, 'NTAG 224 DNA');
    assert.equal(fromBin304.ntag22x.mirrorEnabled, true);

    const mock223 = new MockNTAG22xDNA('223');
    const drv223 = new PN532Driver();
    await drv223.connect(new MockPN532Transport(mock223));
    const tag223 = await new TagManager(drv223).readTag();
    await drv223.disconnect();
    const raw240 = exportRawBinary(tag223);
    assert.equal(raw240.length, 240);
    assert.equal(importRawBinary(raw240, 'ntag223.bin').chip, 'NTAG 223 DNA');

    // 4. Memory Explorer bit-level inspection for NTAG 224 DNA
    const mirrorLayout = getActiveType2MirrorLayout(tag);
    assert.ok(mirrorLayout);
    assert.equal(mirrorLayout.totalLen, 38);
    assert.ok(mirrorLayout.modeLabel.includes('SUNCMAC'));

    const dLockDesc = describeType2Byte(tag, 0x38, 0);
    assert.ok(dLockDesc.title.includes('Dynamic Lock'));
    assert.ok(dLockDesc.pageDesc.includes('4 pages per bit'));

    const cfg0B0 = describeType2Byte(tag, 0x39, 0);
    assert.ok(cfg0B0.bits.some((b) => b.name === 'MIRROR_EN' && b.active));
    assert.ok(cfg0B0.bits.some((b) => b.name.includes('MIRROR_BYTE')));

    const cfg0Auth0 = describeType2Byte(tag, 0x39, 3);
    assert.ok(cfg0Auth0.byteDesc.includes('Pages 16'));

    const keyCfgDesc = describeType2Byte(tag, 0x3D, 0);
    assert.ok(keyCfgDesc.title.includes('KEY_CFG'));

    const cntLimDesc = describeType2Byte(tag, 0x3F, 0);
    assert.ok(cntLimDesc.title.includes('NFC_CNT_LIM'));

    const aesKeyDesc = describeType2Byte(tag, 0x40, 0);
    assert.ok(aesKeyDesc.title.includes('AES_KEY'));
    assert.ok(aesKeyDesc.byteName.includes('K15'));

    const sunKeyDesc = describeType2Byte(tag, 0x44, 0);
    assert.ok(sunKeyDesc.title.includes('SUNCMAC_KEY'));

    const mirroredUserByte = describeType2Byte(tag, tag.ntag22x.mirrorPage, tag.ntag22x.mirrorByte);
    assert.ok(mirroredUserByte.byteDesc.includes('Dynamic UID ASCII Mirror'));
  });

  it('enforces UI, README & Service Worker completeness, zero duplicate cards, Multi-Tag isolation, version 1.3.9 & zero new emojis', async () => {
    const fsNode = await import('node:fs');
    const html = fsNode.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const appJs = fsNode.readFileSync(new URL('../js/app.js', import.meta.url), 'utf8');
    const ntag22xJs = fsNode.readFileSync(new URL('../js/ntag22x.js', import.meta.url), 'utf8');
    const swJs = fsNode.readFileSync(new URL('../sw.js', import.meta.url), 'utf8');
    const buildPy = fsNode.readFileSync(new URL('../build_singlefile.py', import.meta.url), 'utf8');
    const readme = fsNode.readFileSync(new URL('../README.md', import.meta.url), 'utf8');

    // Version & offline caches synced at 1.3.9 while registering js/ntag22x.js
    assert.equal(FIELD532_VERSION, '1.3.9');
    assert.ok(swJs.includes("const CACHE_NAME = 'field532-v1.3.9';"));
    assert.ok(swJs.includes("'./js/ntag22x.js'"));
    assert.ok(buildPy.includes('"js/ntag22x.js"'));

    // CHIP_DOCS present for all 4 NTAG 223/224 DNA variants
    for (const chipName of NTAG22X_CHIPS) {
      assert.ok(CHIP_DOCS[chipName], `Missing CHIP_DOCS for ${chipName}`);
    }

    // Read, Write, Clone #6 & Lab #15 hooks and Multi-Tag isolation (lastTag && lastTag.ntag22x)
    assert.ok(html.includes('x-show="lastTag && lastTag.ntag22x"'));
    assert.ok(html.includes('<option value="208">NTAG 224 DNA (208B)</option>'));
    assert.ok(html.includes("mirrorCardMode === 'ntag22x'"));
    assert.ok(html.includes('provisionNtag22xAction()'));
    assert.ok(html.includes('verifyNtag22xUrlAction()'));
    assert.ok(html.includes('toggleNtag22xTapSimulator()'));
    assert.ok(appJs.includes('writeSunPlaceholderTarget()'));

    // Exactly 14 Clone & Tools numbered cards (no duplicate overlapping cards added!)
    const cloneSection = html.split('<!-- ==================== CLONE & TOOLS TAB ==================== -->')[1]
      .split('<!-- ==================== EMULATE TAB ==================== -->')[0];
    const cardTitles = [...cloneSection.matchAll(/class="lab-head-title"[^>]*>\s*(?:<span>\s*)?(\d+)\./g)].map((m) => Number(m[1]));
    assert.deepEqual(cardTitles, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]);

    // Verify zero emoji characters in js/ntag22x.js
    assert.equal(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u.test(ntag22xJs), false);

    // README documents NTAG 223/224 DNA (StatusDetect) and ntag22x.js
    assert.ok(readme.includes('NTAG 223 DNA / NTAG 224 DNA'));
    assert.ok(readme.includes('ntag22x.js'));
  });
});
describe('Suite 37: Wild Flipper .nfc Edge Cases (Single-Nibble Hex, Partial Trailers, FeliCa v1-v4, Type 2/NTAG 22x Aliases & Type 5 SLIX)', () => {
  it('normalizes single-nibble hex bytes (1 or 2 per line) and partial ?? sector trailers in MIFARE Classic dumps', () => {
    const skylandersLikeNfc = [
      'Filetype: Flipper NFC device',
      'Version: 3',
      'Device type: Mifare Classic',
      'UID: E6 CC A9 5',
      'ATQA: 0 4',
      'SAK: 8',
      'Mifare Classic type: 1K',
      'Data format version: 2',
      'Block 0: E6 CC A9 05 8A 08 04 00 C4 03 00 00 00 00 00 12',
      'Block 1: 4 0 00 00 4A 9F 8E BF 07 05 01 00 00 00 A9 9',
      'Block 2: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00',
      // Key A known, Key B masked as ?? -> trailer must be preserved without fabricating Key B
      'Block 3: 4B 0B 20 10 7C CB 7F 07 88 40 ?? ?? ?? ?? ?? ??',
      'Block 4: ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? ??',
      'Block 7: ?? ?? ?? ?? ?? ?? 78 77 88 C1 B0 B1 B2 B3 B4 B5',
    ].join('\n');

    const tag = importFlipperNfc(skylandersLikeNfc);
    assert.equal(tag.family, 'mifare_classic');
    assert.equal(tag.chip, 'MIFARE Classic 1K');
    assert.equal(tag.uid, 'E6 CC A9 05');
    assert.equal(tag.atqa, '00 04');
    assert.equal(tag.sak, '0x08');
    // Block 1 had three single-nibble tokens (4, 0, 9) — must align to 16 exact bytes, never drop or shift!
    assert.equal(tag.sectors[0].blocks[1].hex, '04 00 00 00 4A 9F 8E BF 07 05 01 00 00 00 A9 09');
    assert.equal(tag.sectors[0].key_a, '4B0B20107CCB');
    assert.equal(tag.sectors[0].key_b || '', '');
    // Sector 1 had unread Block 4 (all ??) + Key-B-only trailer on Block 7
    assert.equal(tag.sectors[1].authed, true);
    assert.equal(tag.sectors[1].key_a, '');
    assert.equal(tag.sectors[1].key_b, 'B0B1B2B3B4B5');
    assert.equal(tag.sectors[1].key_type, 'B');
  });

  it('parses Flipper FeliCa Data format v1 (18B status+block) and v2/v3/v4 service tables + Type 3 NDEF AIB', () => {
    const felicaV1 = [
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: FeliCa',
      'UID: 29 9F FA 53 AB 75 87 6E',
      'Data format version: 1',
      'Manufacture id: 29 9F FA 53 AB 75 87 6E',
      'Manufacture parameter: 00 F1 00 00 00 01 43 00',
      'Blocks total: 2',
      'Blocks read: 2',
      'Block 0: 00 00 DE AD BE EF 00 00 00 00 00 00 00 00 DE AD BE EF',
      'Block 1: 00 00 00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF',
    ].join('\n');
    const tV1 = importFlipperNfc(felicaV1);
    assert.equal(tV1.family, 'type3');
    assert.equal(tV1.protocol, 'FeliCa');
    assert.equal(tV1.sectors.length, 0);
    assert.equal(tV1.felica.idm, '29 9F FA 53 AB 75 87 6E');
    assert.equal(tV1.felica.last_service_result.blocks[0].hex, 'DE AD BE EF 00 00 00 00 00 00 00 00 DE AD BE EF');

    // Construct v3 FeliCa dump with a valid NFC Forum Type 3 NDEF Attribute Info Block on Service 000B
    const ndefBytes = encodeRecords([{ kind: 'uri', prefix: 'https://', uri: 'f532.io' }]);
    const aib = new Uint8Array([0x10, 0x04, 0x01, 0x00, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, ndefBytes.length, 0x00, 0x00]);
    let sum = 0;
    for (let i = 0; i < 14; i++) sum += aib[i];
    aib[14] = (sum >> 8) & 0xFF;
    aib[15] = sum & 0xFF;
    const blk1 = new Uint8Array(16);
    blk1.set(ndefBytes.slice(0, 16), 0);

    const felicaV3 = [
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: FeliCa',
      'UID: 01 12 34 56 78 9A BC DE',
      'Data format version: 3',
      'Manufacture id: 01 12 34 56 78 9A BC DE',
      'Manufacture parameter: 0B 0B 08 20 20 20 FF FF',
      'IC Type: FeliCa Standard RC-S9X4, Japan Transit IC',
      'System 00: 12FC | Key version 0001 |',
      'Service 000: | Code 0009 | Attrib. 09 | Public  | Random | Read/Write | Key version 0003 |',
      'Service 001: | Code 000B | Attrib. 0B | Public  | Random | Read Only  | Key version 0004 |',
      `Block 0000: | Service code 000B | Block index 00 | Data: ${fmtHex(aib)} |`,
      `Block 0001: | Service code 000B | Block index 01 | Data: ${fmtHex(blk1)} |`,
    ].join('\n');

    const tV3 = importFlipperNfc(felicaV3);
    assert.equal(tV3.family, 'type3');
    assert.equal(tV3.chip, 'FeliCa Standard RC-S9X4, Japan Transit IC');
    assert.deepEqual(tV3.felica.system_codes, ['12FC']);
    assert.equal(tV3.user_bytes, 208);
    assert.equal(tV3.records.length, 1);
    assert.equal(tV3.records[0].full_uri, 'https://f532.io');

    // Verify FeliCa Flipper .nfc export -> import round-trip
    const rtFelica = importFlipperNfc(exportFlipperNfc(tV3));
    assert.equal(rtFelica.family, 'type3');
    assert.equal(rtFelica.records[0].full_uri, 'https://f532.io');
  });

  it('maps Flipper Ultralight 11/21/C & NTAG 22x aliases, out-of-order pages, lock/AUTH0 flags, SLIX Type 5 dumps, and rejects non-tag .nfc resources', () => {
    const ul11Lines = [
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: Mifare Ultralight 11',
      'UID: 04 11 22 33 44 55 66',
      'ATQA: 00 44',
      'SAK: 00',
      'Page 3: E1 10 06 00',
      'Page 0: 04 11 22 BD',
      'Page 1: 33 44 55 66',
      'Page 2: 00 48 0F 00',
      'Page 4: 03 00 FE 00',
    ];
    for (let p = 5; p < 16; p++) ul11Lines.push(`Page ${p}: 00 00 00 00`);
    ul11Lines.push('Page 16: 04 00 00 04'); // CFG0 AUTH0 = page 4
    for (let p = 17; p < 20; p++) ul11Lines.push(`Page ${p}: 00 00 00 00`);

    const ul11 = importFlipperNfc(ul11Lines.join('\r\n'));
    assert.equal(ul11.chip, 'MIFARE Ultralight EV1 (48B)');
    assert.equal(ul11.user_bytes, 48);
    assert.equal(ul11.locked, true);
    assert.equal(ul11.password_protected, true);
    assert.equal(ul11.auth0, 4);
    assert.equal(ul11.pages[16].region, 'config');

    // NTAG 223 DNA Flipper alias + 60-page geometry + NTAG 22x config summary
    const n223Lines = [
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: NTAG/Ultralight',
      'NTAG/Ultralight type: NTAG 223 DNA',
      'UID: 04 1A 2B 3C 4D 5E 6F',
      'ATQA: 00 44',
      'SAK: 00',
      'Mifare version: 00 04 04 02 01 00 11 03',
      'Page 0: 04 1A 2B 00',
      'Page 1: 3C 4D 5E 6F',
      'Page 2: 00 00 00 00',
      'Page 3: E1 10 12 00',
      'Page 4: 03 00 FE 00',
    ];
    for (let p = 5; p < 60; p++) n223Lines.push(`Page ${p}: 00 00 00 00`);
    const n223 = importFlipperNfc(n223Lines.join('\n'));
    assert.equal(n223.chip, 'NTAG 223 DNA');
    assert.equal(n223.user_bytes, 144);
    assert.ok(n223.ntag22x);

    const slixNfc = [
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: SLIX',
      'UID: E0 04 01 50 AA BB CC DD',
      'Block Count: 4',
      'Block Size: 04',
      'Data Content: E1 40 04 00 03 08 D1 01 04 54 02 65 6E 4F FE 00',
      'Security Status: 00 00 00 01',
    ].join('\n');
    const slix = importFlipperNfc(slixNfc);
    assert.equal(slix.family, 'type5');
    assert.equal(slix.protocol, 'ISO15693-3');
    assert.equal(slix.user_bytes, 16);
    assert.equal(slix.locked, true);
    assert.equal(slix.pages.length, 0);
    assert.equal(slix.records.length, 1);
    assert.equal(slix.records[0].text, 'O');

    assert.throws(() => importFlipperNfc('Filetype: Flipper EMV resources\nVersion: 1\nA0000000031010: VISA'), /Unsupported Flipper file type/);
    assert.throws(() => importFlipperNfc('# Default keys\nFFFFFFFFFFFF\nA0A1A2A3A4A5\n'), /key dictionary/i);
  });
});

describe('Suite 38: Universal Tag Importers, Multi-Width Key Dicts, Extended Type 2 Silicon & MIFARE Ultralight AES (CMAC_PROT)', () => {
  it('verifies MIFARE Ultralight AES (MF0AES20) 3-pass auth + CMAC_PROT against real silicon trace and runs full read/write/key-provision lifecycle', async () => {
    // 1. Bit-exact real-silicon verification (Proxmark3 hf_14a_mful_aes_defaultkey_secure_message.trace)
    const traceSim = new MockUltralightAES({
      cmacProt: true,
      fixedRndBHex: '0C83A4048F9118B0291224D23224012D',
    });
    const traceDrv = traceSim.createMockDriver();
    const session = await ultralightAesAuth(traceDrv, 1, {
      keyNo: 0,
      keyHex: NTAG22X_ZERO_KEY_HEX,
      cmacProt: true,
      rndAOverride: '01010101010101010101010101010101',
    });
    assert.equal(session.sesAuthMacKeyHex, 'AEF6ECCDC39FDFA1742DFFF20BF22687');
    const gv = await ultralightAesTransceive(traceDrv, 1, session, new Uint8Array([0x60]));
    assert.equal(gv.status, 0);
    assert.equal(gv.txMacHex, '0F27D551860270D8');
    assert.equal(gv.rxMacHex, '0C710E842217FD95');
    assert.equal(gv.rxMacVerified, true);
    assert.equal(fmtHex(gv.data), '00 04 03 01 04 00 0F 03');

    // 2. End-to-end TagManager key provisioning, CMAC_PROT=1 + PROT=1 NDEF write & verified read-back
    const ulSim = new MockUltralightAES();
    const mgr = new TagManager(ulSim.createMockDriver());
    const customKey = '00112233445566778899AABBCCDDEEFF';
    const prov = await mgr.setUltralightAesKey({
      currentKeyHex: NTAG22X_ZERO_KEY_HEX,
      newDataProtKeyHex: customKey,
      auth0: 4,
      protectRead: true,
      cmacProt: true,
    });
    assert.equal(prov.chip, 'MIFARE Ultralight AES');
    assert.equal(prov.cmacProt, true);
    assert.equal(prov.auth0, 4);

    // Unauthenticated read cannot read protected user pages (PROT=1 from page 4)
    const unauthTag = await mgr.readTag();
    assert.equal(unauthTag.chip, 'MIFARE Ultralight AES');
    assert.equal(unauthTag.records.length, 0);

    // Authenticated write & read over CMAC_PROT=1 secure messaging
    const wr = await mgr.writeNdef([{ kind: 'uri', uri: 'https://field532.local/ulaes' }], {
      ntag224KeyHex: customKey,
      verify: true,
    });
    assert.equal(wr.chip, 'MIFARE Ultralight AES');
    assert.equal(wr.verified, true);

    const authTag = await mgr.readTag({ ntag224KeyHex: customKey });
    assert.equal(authTag.chip, 'MIFARE Ultralight AES');
    assert.equal(authTag.pages.length, 60);
    assert.equal(authTag.signature_verified, true);
    assert.equal(authTag.signature_curve, 'secp192r1');
    assert.equal(authTag.ultralight_aes?.cmacProt, true);
    assert.equal(authTag.ultralight_aes?.protReadWrite, true);
    assert.equal(authTag.records.length, 1);
    assert.equal(authTag.records[0].full_uri, 'https://field532.local/ulaes');

    // Memory Explorer documents CMAC_PROT bit 5 on CFG1 (Page 42) and reversed DataProtKey on Page 48
    const cfg1Doc = describeType2Byte(authTag, 42, 0);
    assert.ok(cfg1Doc.bits.some((b) => b.name === 'CMAC_PROT' && b.active));
    const keyDoc = describeType2Byte(authTag, 48, 0);
    assert.ok(keyDoc.byteName.includes('K15'));
    assert.equal(describeType2PageRole(authTag, 48, 'config'), 'config · DataProtKey');
  });

  it('identifies all 12 extended Type 2 silicon variants, decodes live NTAG213 TT 0xA4 status, and handles non-Plus NTAG I2C & vendor UIDs', async () => {
    assert.equal(identifyType2FromVersion(parseHex('00 04 03 01 02 00 0B 03')), 'MIFARE Ultralight Nano');
    assert.equal(identifyType2FromVersion(parseHex('00 04 03 01 04 00 0F 03')), 'MIFARE Ultralight AES');
    assert.equal(identifyType2FromVersion(parseHex('00 04 04 01 02 00 0B 03')), 'NTAG210u');
    assert.equal(identifyType2FromVersion(parseHex('00 04 04 02 03 00 0F 03')), 'NTAG213 TT');
    assert.equal(identifyType2FromVersion(parseHex('00 04 04 04 01 00 0F 03')), 'NTAG213F');
    assert.equal(identifyType2FromVersion(parseHex('00 04 04 04 01 00 13 03')), 'NTAG216F');
    assert.equal(identifyType2FromVersion(parseHex('00 04 04 05 02 01 13 03')), 'NTAG I2C 1K');
    assert.equal(identifyType2FromVersion(parseHex('00 04 04 05 02 01 15 03')), 'NTAG I2C 2K');
    assert.equal(identifyType2FromVersion(parseHex('00 04 04 05 02 02 13 03')), 'NTAG I2C Plus 1K');
    assert.equal(identifyType2FromVersion(parseHex('00 04 04 05 02 02 15 03')), 'NTAG I2C Plus 2K');

    // Live NTAG213 TT READ_TT_STATUS (0xA4 0x00) decoding
    const ttClosed = decodeNtag213TtStatus(parseHex('53 45 41 4C 00'));
    assert.equal(ttClosed.intact, true);
    assert.equal(ttClosed.messageAscii, 'SEAL');
    const ttOpen = decodeNtag213TtStatus(parseHex('4F 50 45 4E 01'));
    assert.equal(ttOpen.intact, false);
    assert.equal(ttOpen.everOpened, true);
    assert.equal(ttOpen.messageAscii, 'OPEN');

    // Live mock NTAG213 TT read over TagManager triggers 0xA4 automatically
    const ttPages = Array.from({ length: 45 }, () => new Uint8Array(4));
    ttPages[0] = parseHex('04 99 33 26');
    ttPages[1] = parseHex('44 55 66 77');
    ttPages[2] = parseHex('44 48 00 00');
    ttPages[3] = parseHex('E1 10 12 00');
    ttPages[4] = parseHex('03 00 FE 00');
    ttPages[41] = parseHex('04 02 00 FF');
    const ttDrv = {
      connected: true,
      log: { add() {} },
      async setRfField() {},
      async setMaxRetries() {},
      async inSelect() { return 0; },
      async inListPassiveTarget() {
        return [{ tg: 1, protocol: 'ISO14443-A', atqa: parseHex('00 44'), sak: 0x00, uid: parseHex('04 99 33 44 55 66 77') }];
      },
      async inDataExchange(_tg, cmd) {
        if (cmd[0] === 0x60) return { status: 0, data: parseHex('00 04 04 02 03 00 0F 03') };
        if (cmd[0] === 0xA4 && cmd[1] === 0x00) return { status: 0, data: parseHex('54 41 4D 50 01') };
        if (cmd[0] === 0x3A) {
          const out = [];
          for (let p = cmd[1]; p <= cmd[2]; p++) out.push(ttPages[p] || new Uint8Array(4));
          return { status: 0, data: concatBytes(...out) };
        }
        return { status: 1, data: new Uint8Array(0) };
      },
    };
    const ttRead = await new TagManager(ttDrv).readTag();
    assert.equal(ttRead.chip, 'NTAG213 TT');
    assert.equal(ttRead.tamper_status?.family, 'ntag213_tt');
    assert.equal(ttRead.tamper_status?.everOpened, true);
    assert.equal(ttRead.tamper_status?.messageAscii, 'TAMP');

    // Vendor UID0 docs in Memory Explorer (0x02 STMicroelectronics, 0x05 Infineon)
    const stBin = new Uint8Array(208);
    stBin.set(parseHex('02 A3 11 38 22 33 44 55 00 48 00 00 E1 10 14 00 03 00 FE 00'), 0);
    const stTag = importRawBinary(stBin, 'st25tn01k.bin');
    assert.equal(stTag.chip, 'ST25TN01K');
    assert.ok(describeType2Byte(stTag, 0, 0).byteDesc.includes('STMicroelectronics'));

    const infBin = new Uint8Array(152);
    infBin.set(parseHex('05 30 22 9F 33 44 55 66 44 48 00 00 E1 10 10 00 03 00 FE 00'), 0);
    const infTag = importRawBinary(infBin, 'myd_move.bin');
    assert.equal(infTag.chip, 'Infineon my-d move');
    assert.ok(describeType2Byte(infTag, 0, 0).byteDesc.includes('Infineon'));
  });

  it('disambiguates 2048B MIFARE Classic 2K vs NTAG I2C Plus 2K, 96B Original Jewel, 68B/516B ST25TB, and 240B UL-AES vs NTAG 223 DNA', () => {
    // 1. 2048B MIFARE Classic 2K (32 sectors) vs 2048B NTAG I2C Plus 2K
    const mfc2kBuf = new Uint8Array(2048);
    mfc2kBuf.set(parseHex('20 48 BE EF 39 08 04 00 04 00 62 63 64 65 66 67'), 0);
    for (let sec = 0; sec < 32; sec++) {
      mfc2kBuf.set(parseHex('FF FF FF FF FF FF FF 07 80 69 FF FF FF FF FF FF'), (sec * 4 + 3) * 16);
    }
    const mfc2k = importRawBinary(mfc2kBuf, 'badge_2k.mfd');
    assert.equal(mfc2k.family, 'mifare_classic');
    assert.equal(mfc2k.chip, 'MIFARE Classic 2K');
    assert.equal(mfc2k.sectors.length, 32);
    assert.equal(mfc2k.user_bytes, 1520);
    assert.equal(mfc2k.mifare?.is2k, true);
    assert.equal(mfc2k.mifare?.is4k, false);
    assert.equal(exportRawBinary(mfc2k).length, 2048);
    const mfc2kFlp = importFlipperNfc(exportFlipperNfc(mfc2k));
    assert.equal(mfc2kFlp.chip, 'MIFARE Classic 2K');
    assert.equal(mfc2kFlp.sectors.length, 32);

    const i2c2kBuf = new Uint8Array(2048);
    i2c2kBuf.set(parseHex('04 11 22 BB 33 44 55 66 44 48 00 00 E1 10 EA 00 03 00 FE 00'), 0);
    const i2c2k = importRawBinary(i2c2kBuf, 'nt3h2211.bin');
    assert.equal(i2c2k.family, 'type2');
    assert.equal(i2c2k.chip, 'NTAG I2C Plus 2K');

    // 2. 96B Original Innovision Jewel (IRT5001)
    const jewel96 = new Uint8Array(96);
    jewel96.set(parseHex('00 00 04 AA 55 11 00 00 00 00 E1 10 0C 00 03 08 D1 01 04 54 02 65 6E 4A FE'), 0);
    const jTag = importRawBinary(jewel96, 'jewel_96.bin');
    assert.equal(jTag.family, 'type1');
    assert.equal(jTag.chip, 'Innovision Jewel (IRT5001)');
    assert.equal(jTag.records.length, 1);
    assert.equal(jTag.records[0].text, 'J');

    // 3. 68B ST25TB512 & 516B SRIX4K raw binary round-trip
    const st68 = new Uint8Array(68).fill(0xFF);
    st68.set(parseHex('10 00 00 00'), 5 * 4);
    const stTag = importRawBinary(st68, 'st25tb512.bin');
    assert.equal(stTag.family, 'st25tb');
    assert.equal(stTag.protocol, 'ISO14443-B');
    assert.equal(stTag.st25tb?.counter_block5, 16);
    assert.equal(exportRawBinary(stTag).length, 68);
    assert.ok(describeType2Byte(stTag, 5, 0).title.includes('Down-Counter'));

    // 4. 240B MIFARE Ultralight AES vs NTAG 223 DNA
    const ulAes240 = new Uint8Array(240);
    ulAes240.set(parseHex('04 88 22 26 33 44 55 66 44 48 00 00 E1 10 12 00 03 00 FE 00'), 0);
    ulAes240.set(parseHex('20 05 00 00'), 42 * 4); // CMAC_PROT=1, VCTID=0x05
    const ulAesTag = importRawBinary(ulAes240, 'dump.bin');
    assert.equal(ulAesTag.chip, 'MIFARE Ultralight AES');
    assert.equal(ulAesTag.ultralight_aes?.cmacProt, true);
  });

  it('imports and round-trips Flipper v4 Type 4 Tag, Mifare DESFire, Mifare Plus, ST25TB, ISO14443-3A/3B, .mct/.eml, .picopass, Proxmark3/Metrodroid JSON, and multi-width key dicts', () => {
    // 1. Flipper v4 Type 4 Tag with NDEF Data + ATS
    const t4Flp = importFlipperNfc([
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: Type 4 Tag',
      'UID: 04 44 55 66 77 88 99',
      'ATQA: 03 44',
      'SAK: 20',
      'T0: 75',
      'TA(1): 77',
      'TB(1): 81',
      'TC(1): 02',
      'T1...Tk: 80',
      'NDEF Data Size: 15',
      'NDEF Data: D1 01 0B 55 04 66 35 33 32 2E 6C 6F 63 61 6C',
    ].join('\n'));
    assert.equal(t4Flp.family, 'type4');
    assert.equal(t4Flp.ats_hex, '06 75 77 81 02 80');
    assert.equal(t4Flp.records.length, 1);
    assert.equal(t4Flp.records[0].full_uri, 'https://f532.local');
    const t4Round = importFlipperNfc(exportFlipperNfc(t4Flp));
    assert.equal(t4Round.records[0].full_uri, 'https://f532.local');
    assert.equal(t4Round.ats_hex, '06 75 77 81 02 80');

    // 2. Flipper v4 Mifare DESFire EV2 8K & Mifare Plus EV1 2K SL3 & ST25TB & ISO14443-3B
    const dfFlp = importFlipperNfc([
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: Mifare DESFire',
      'UID: 04 2F 19 0A CD 66 80',
      'ATQA: 03 44',
      'SAK: 20',
      'PICC Version: 04 01 01 12 00 1A 05 04 01 01 02 01 1A 05 04 2F 19 0A CD 66 80 BA 54 10 20 30 40 24',
      'PICC Free Memory: 7936',
      'Application Count: 1',
      'Application IDs: E1 04 00',
    ].join('\n'));
    assert.equal(dfFlp.family, 'desfire');
    assert.equal(dfFlp.chip, 'MIFARE DESFire EV2 8K');
    assert.equal(dfFlp.desfire?.storageBytes, 8192);
    assert.deepEqual(dfFlp.desfire?.aids, ['E10400']);

    const mpFlp = importFlipperNfc([
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: Mifare Plus',
      'UID: 04 51 62 73 84 95 A6',
      'ATQA: 00 44',
      'SAK: 20',
      'Security Level: SL3',
      'Card Type: Plus EV1',
      'Memory Size: 2K',
    ].join('\n'));
    assert.equal(mpFlp.chip, 'MIFARE Plus EV1 2K (SL3)');
    assert.equal(mpFlp.security_card?.mifare_plus?.securityLevel, 'SL3');

    const stFlp = importFlipperNfc([
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: ST25TB',
      'UID: D0 02 18 AA 11 22 33 44',
      'ST25TB Type: 512AT',
      'Block 0: 00 49 52 53',
      'Block 5: 2A 00 00 00',
      'System OTP Block: FE FF FF FF',
    ].join('\n'));
    assert.equal(stFlp.family, 'st25tb');
    assert.equal(stFlp.chip, 'ST25TB512-AT');
    assert.equal(stFlp.locked, true);
    const stRound = importFlipperNfc(exportFlipperNfc(stFlp));
    assert.equal(stRound.st25tb?.counter_block5, 42);

    const b3Flp = importFlipperNfc([
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: ISO14443-3B',
      'UID: E0 02 22 33',
      'Application data: 00 00 00 00',
      'Protocol info: 71 81 80',
    ].join('\n'));
    assert.equal(b3Flp.protocol, 'ISO14443-B');
    assert.equal(b3Flp.atqb_hex, '50 E0 02 22 33 00 00 00 00 71 81 80');

    // 3. Flipper Picopass (.picopass) + Memory Explorer
    const pico = importPicopass([
      'Filetype: Flipper Picopass device',
      'Version: 1',
      'Credential: 00 00 C0 00 45 02 1E 58',
      'Block 0: 6D C2 5B 15 FE FF 12 E0',
      'Block 1: 12 FF FF FF 7F 1F FF 3C',
      'Block 2: FF FF FF FF 05 FE FF FF',
      'Block 7: 78 36 02 A2 28 30 10 E8',
    ].join('\n'));
    assert.equal(pico.family, 'picopass');
    assert.equal(pico.uid, '6D C2 5B 15 FE FF 12 E0');
    assert.ok(describeType2Byte(pico, 1, 7).bits.some((b) => b.name === 'FUSE_PERS'));

    // 4. MifareClassicTool (.mct) & Proxmark3 (.eml)
    const mctTxt = [
      '+Sector: 0',
      '01020304040804000000000000000000',
      '00000000000000000000000000000000',
      '00000000000000000000000000000000',
      '------------FF078069A0A1A2A3A4A5',
      '+Sector: 1',
      '0308D101045402656E4DFE0000000000',
      '00000000000000000000000000000000',
      '00000000000000000000000000000000',
      'D3F7D3F7D3F77F078840FFFFFFFFFFFF',
    ].join('\n');
    const mctTag = importMctOrEml(mctTxt, 'sample.mct');
    assert.equal(mctTag.family, 'mifare_classic');
    assert.equal(mctTag.sectors[0].key_a, '');
    assert.equal(mctTag.sectors[0].key_b, 'A0A1A2A3A4A5');
    assert.equal(mctTag.records.length, 1);
    assert.equal(mctTag.records[0].text, 'M');

    // 5. Proxmark3 JSON & Metrodroid relaxed-integer-key JSON
    const pm3Iclass = importTagJson(JSON.stringify({
      Created: 'proxmark3',
      FileType: 'iclass',
      Card: { CSN: '6DC25B15FEFF12E0' },
      blocks: { '0': '6DC25B15FEFF12E0', '1': '12FFFFFF7F1FFF3C' },
    }));
    assert.equal(pm3Iclass.family, 'picopass');

    const mdRelaxedFelica = importTagJson('{ "tagId": "0102030405060708", "felica": { "systems": { 32776: { "services": { 279: { "blocksMap": { 0: { "data": "00112233445566778899aabbccddeeff" } } } } } } } }');
    assert.equal(mdRelaxedFelica.family, 'type3');
    assert.deepEqual(mdRelaxedFelica.felica?.system_codes, ['8008']);

    // 6. Multi-width key dictionaries (4B/6B/8B/16B/24B + binary .farebotkeys)
    const multi = parseMultiKeyDictionary([
      '# Multi-width test',
      '12345678',
      'A0A1A2A3A4A5',
      'AEA684A6DAB23278 # iCLASS AA1',
      '49454D4B41455242214E4143554F5946',
      '010203040506070801020304050607080102030405060708',
    ].join('\n'));
    assert.deepEqual(multi.passwords4, ['12345678']);
    assert.deepEqual(multi.keys6, ['A0A1A2A3A4A5']);
    assert.deepEqual(multi.keys8, ['AEA684A6DAB23278']);
    assert.deepEqual(multi.keys16, ['49454D4B41455242214E4143554F5946']);
    assert.deepEqual(multi.keys24, ['010203040506070801020304050607080102030405060708']);
    assert.equal(multi.total, 5);

    const binFarebot = parseMultiKeyDictionary(parseHex('000000000000FFFFFFFFFFFFA0A1A2A3A4A5'));
    assert.equal(binFarebot.format, 'farebot_binary_keys');
    assert.deepEqual(binFarebot.keys6, ['000000000000', 'FFFFFFFFFFFF', 'A0A1A2A3A4A5']);
  });
});

describe('Suite 39: ISO 14443-4A/4B Transit & Wallet Smartcards, NTAG 424 DNA TagTamper, DESFire Light / NTAG 413 / MF3ICD40 & Magic Gen3/Gen4 Cards', () => {
  it('supports NTAG 424 DNA TagTamper (NT4H2421Tx) live 0xF7 status, {TT} SDM URL provisioning, CMAC verification & Memory Explorer bitfields', async () => {
    const {
      MockNTAG424DNA, identifyDesfireChip, verifyNtag424SunUrl,
    } = await import('../js/desfire.js');
    const { buildStructuredMemorySections, describeStructuredMemoryByte } = await import('../js/memdocs.js');

    assert.equal(identifyDesfireChip(0x04, 0x02, 0x30, 0x00, 0x11), 'NTAG 424 DNA TagTamper');
    assert.equal(identifyDesfireChip(0x04, 0x02, 0x10, 0x00, 0x0F), 'NTAG 413 DNA');
    assert.equal(identifyDesfireChip(0x08, 0x02, 0x30, 0x00, 0x0F), 'MIFARE DESFire Light');
    assert.equal(identifyDesfireChip(0x01, 0x01, 0x00, 0x02, 0x18), 'MIFARE DESFire (MF3ICD40 4 KB)');

    const mockTt = new MockNTAG424DNA(parseHex('04 42 47 77 88 99 80'), {
      tagTamper: true,
      ttPerm: 'O',
      ttCurr: 'C',
    });
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(mockTt));
    const mgr = new TagManager(drv);

    // Provision plain UID + CTR + {TT} + CMAC template onto NTAG 424 DNA TagTamper
    const prov = await mgr.provisionNtag424SunTag({
      urlTemplate: 'https://seal.field532.dev/t?u={UID}&n={CTR}&tt={TT}&m={CMAC}',
      accessHex: '00E0',
      sdmMetaReadKeyNo: 0x0E,
      sdmFileReadKeyNo: 0,
      macInputScope: 'dynamic_span',
    });
    assert.equal(prov.template.hasTt, true);
    assert.ok(Number.isInteger(prov.template.ttStatusOffset));

    const ttDirect = await mgr.readNtag424TtStatus({ useAuth: false });
    assert.equal(ttDirect.permChar, 'O');
    assert.equal(ttDirect.currChar, 'C');
    assert.equal(ttDirect.tampered, true);

    const tag = await mgr.readTag();
    await drv.disconnect();

    assert.equal(tag.chip, 'NTAG 424 DNA TagTamper');
    assert.equal(tag.tamper_status.permChar, 'O');
    assert.equal(tag.tamper_status.currChar, 'C');
    assert.equal(tag.records.length, 1);
    const tappedUrl = tag.records[0].full_uri;
    assert.ok(tappedUrl.includes('&tt=OC&m='));

    const verified = verifyNtag424SunUrl(tappedUrl, {
      sdmMacKeyHex: '00000000000000000000000000000000',
    });
    assert.equal(verified.cmacVerified, true);
    assert.equal(verified.ttStatus, 'OC');

    // Memory Explorer sections include t4_cc, t4_ndef (with TTStatus span), t4_fsettings (with TTStatus bit 3 & TTStatusOffset), and t4_ttstatus (0xF7)
    const secs = buildStructuredMemorySections(tag);
    assert.deepEqual(secs.map((s) => s.id), ['t4_cc', 't4_ndef', 't4_fsettings', 't4_ttstatus']);
    const ndefSec = secs.find((s) => s.id === 't4_ndef');
    assert.ok(ndefSec.sdmSpans.some((sp) => sp.label.startsWith('TTStatus ')));

    const sdmOptDoc = describeStructuredMemoryByte(tag, 't4_fsettings', 0, 7);
    assert.ok(sdmOptDoc.bits.some((b) => b.name === 'TTStatus' && b.active));
    const ttByte0Doc = describeStructuredMemoryByte(tag, 't4_ttstatus', 0, 0);
    assert.ok(ttByte0Doc.byteDesc.includes('TAMPER LATCHED'));
  });

  it('authenticates OSPT CIPURSE Rev2 (3-pass AES-128 00 84 / 00 82) and inspects Apple VAS, Smart Tap 2.1, HID Seos, CEPAS 2.0 & Korea T-money', async () => {
    const { fmtHexCompact } = await import('../js/constants.js');
    const {
      deriveCipurseSessionAndCryptograms, authenticateCipurseAes,
      buildAppleVasGetDataApdu, parseCepasPurseRecord, inspectSecurityCardDeep,
    } = await import('../js/security_cards.js');
    const { buildStructuredMemorySections, describeStructuredMemoryByte } = await import('../js/memdocs.js');

    // 1. OSPT CIPURSE 3-pass AES-128 Mutual Auth + EF R/W
    const keyBytes = parseHex('00112233445566778899AABBCCDDEEFF');
    const rp16 = parseHex('101112131415161718191A1B1C1D1E1F');
    const rP6 = parseHex('A1A2A3A4A5A6');
    let lastEfSelected = '2FF7';
    let ef0001 = parseHex('CAFEBABE11223344');

    const mockCipurseDrv = {
      log: { add() {} },
      async pollForTarget() { return [{ tg: 1, uid: parseHex('04C19011223380'), sak: 0x20, atqa: parseHex('0004'), protocol: 'ISO14443-A' }]; },
      async inListPassiveTarget() { return [{ tg: 1, uid: parseHex('04C19011223380'), sak: 0x20, atqa: parseHex('0004'), protocol: 'ISO14443-A' }]; },
      async inDataExchange(_tg, apdu) {
        const hex = fmtHex(apdu).replace(/\s+/g, '');
        if (hex.startsWith('00A40400054144204631')) {
          return { status: 0, data: parseHex('6F 08 84 05 41 44 20 46 31 90 00') };
        }
        if (hex === '00A40200022FF700' || hex === '00A40000022FF700') {
          lastEfSelected = '2FF7';
          return { status: 0, data: parseHex('90 00') };
        }
        if (hex.startsWith('00A40200020001') || hex.startsWith('00A40000020001')) {
          lastEfSelected = '0001';
          return { status: 0, data: parseHex('90 00') };
        }
        if (hex.startsWith('00B00000')) {
          const payload = lastEfSelected === '2FF7'
            ? parseHex('02 01 03 08 00 40 00 02') // CIPURSE-T profile
            : ef0001;
          return { status: 0, data: concatBytes(payload, parseHex('90 00')) };
        }
        if (hex.startsWith('00D6')) {
          const lc = apdu[4];
          ef0001 = apdu.slice(5, 5 + lc);
          return { status: 0, data: parseHex('90 00') };
        }
        if (hex === '0084000016') {
          return { status: 0, data: concatBytes(rp16, rP6, parseHex('90 00')) };
        }
        if (hex.startsWith('0082000126')) {
          const cP = apdu.slice(5, 21);
          const rT16 = apdu.slice(21, 37);
          const rT6 = apdu.slice(37, 43);
          const d = deriveCipurseSessionAndCryptograms({ keyBytes, rp16, rP6, rT16, rT6 });
          assert.deepEqual(cP, d.cP);
          return { status: 0, data: concatBytes(d.cT, parseHex('90 00')) };
        }
        return { status: 0, data: parseHex('6A 82') };
      },
    };

    const authRes = await authenticateCipurseAes(mockCipurseDrv, 1, {
      keyNo: 1,
      keyHex: fmtHexCompact(keyBytes),
    });
    assert.equal(authRes.authenticated, true);
    assert.equal(authRes.sessionKeyHex.length, 32);

    const mgr = new TagManager(mockCipurseDrv);
    const wr = await mgr.runCipurseOp({ op: 'write', fileIdHex: '0001', dataHex: 'DEADBEEF55667788' });
    assert.equal(wr.bytesWritten, 8);
    const rd = await mgr.runCipurseOp({ op: 'read', fileIdHex: '0001', length: 8 });
    assert.equal(rd.hex, 'DE AD BE EF 55 66 77 88');

    // 2. Apple VAS 80 CA 01 01 APDU builder + Singapore CEPAS 2.0 95B purse + Korea T-money + Smart Tap + Seos
    const vasApdu = buildAppleVasGetDataApdu('pass.com.field532.demo');
    assert.equal(vasApdu[0], 0x80);
    assert.equal(vasApdu[1], 0xCA);
    assert.ok(fmtHexCompact(vasApdu).includes('9F2520')); // 32B SHA-256 Merchant ID hash TLV

    const cepasBytes = new Uint8Array(95);
    cepasBytes[0] = 0x02; // CEPAS v2
    cepasBytes[1] = 0x01;
    // Balance = +2450 SGD cents ($24.50) -> 0x000992
    cepasBytes[2] = 0x00; cepasBytes[3] = 0x09; cepasBytes[4] = 0x92;
    // 16-digit BCD CAN: 1001 2233 4455 6677
    cepasBytes.set(parseHex('10 01 22 33 44 55 66 77'), 8);
    // Expiry days since 1995-01-01 = 12000
    cepasBytes[24] = (12000 >>> 8) & 0xFF; cepasBytes[25] = 12000 & 0xFF;
    const parsedCepas = parseCepasPurseRecord(cepasBytes);
    assert.equal(parsedCepas.balanceCents, 2450);
    assert.ok(parsedCepas.balanceFormatted.includes('24.50'));
    assert.equal(parsedCepas.can, '1001223344556677');

    // Multi-applet smartcard mock verifying inspectSecurityCardDeep + Memory Explorer structured CEPAS & DESFire sections
    const multiSmartDrv = {
      async inDataExchange(_tg, apdu) {
        const hex = fmtHex(apdu).replace(/\s+/g, '');
        if (hex === '00A404000A4F53452E5641532E303100') {
          return { status: 0, data: parseHex('6F 12 50 08 50 61 73 73 20 56 41 53 9F 21 02 01 00 9F 23 02 00 03 90 00') };
        }
        if (hex.startsWith('00A4040009A000000476D0000111')) {
          return { status: 0, data: parseHex('6F 08 C0 02 02 01 C1 02 02 00 90 00') };
        }
        if (hex.startsWith('00A404000AA0000004400001010001')) {
          return { status: 0, data: parseHex('6F 0A 06 08 2B 06 01 04 01 81 E4 38 90 00') };
        }
        if (hex === '903203000000' || hex === '90320300005F') {
          return { status: 0, data: concatBytes(cepasBytes, parseHex('90 00')) };
        }
        if (hex.startsWith('00A4040007D4100000030001')) {
          return { status: 0, data: parseHex('6F 0C B0 0A 10 10 00 12 34 56 78 90 00 00 90 00') };
        }
        if (hex === '904C000004') {
          return { status: 0, data: parseHex('00 00 3A 98 90 00') }; // 15,000 KRW
        }
        return { status: 0, data: parseHex('6A 82') };
      },
    };
    const deep = await inspectSecurityCardDeep(multiSmartDrv, 1, 0x20);
    assert.ok(deep.apple_vas);
    assert.ok(deep.smart_tap);
    assert.ok(deep.seos);
    assert.equal(deep.cepas.balanceCents, 2450);
    assert.equal(deep.tmoney.balanceKrw, 15000);

    const cepasTag = { family: 'type4', chip: 'Singapore CEPAS 2.0 Card (EZ-Link / NETS)', pages: [], sectors: [], security_card: { cepas: deep.cepas } };
    const cepasSecs = buildStructuredMemorySections(cepasTag);
    assert.equal(cepasSecs[0].id, 't4_sc_cepas');
    const balByteDoc = describeStructuredMemoryByte(cepasTag, 't4_sc_cepas', 0, 3);
    assert.ok(balByteDoc.byteDesc.includes('24.50'));
  });

  it('probes, dumps, configures, and clones Magic Gen3 APDU (90 F0 CC CC 10) & Magic Gen4 GTU (CF <pwd4>) cards', async () => {
    const { fmtHexCompact } = await import('../js/constants.js');
    const { buildSectorTrailer } = await import('../js/mifare_tools.js');

    // Stateful Magic Gen3 / Gen4 mock
    let activeGen = 'gen4';
    const blocks = Array.from({ length: 64 }, (_, i) => {
      const b = new Uint8Array(16);
      if (i === 0) b.set(parseHex('11 22 33 44 00 08 04 00 62 63 64 65 66 67 68 69'));
      else if (i % 4 === 3) b.set(buildSectorTrailer({ keyAHex: 'FFFFFFFFFFFF', keyBHex: 'FFFFFFFFFFFF' }));
      else b[0] = i;
      return b;
    });
    let uidLen = 4;
    let shadowMode = 0;

    const magicDrv = {
      log: { add() {} },
      async setRfField() {},
      async setMaxRetries() {},
      async readRegister() { return { 0x6302: 0x80, 0x6303: 0x80, 0x633D: 0x00 }; },
      async writeRegister() {},
      async inListPassiveTarget() {
        const uid = uidLen === 7 ? blocks[0].slice(0, 7) : blocks[0].slice(0, 4);
        return [{ tg: 1, uid, sak: 0x08, atqa: parseHex('0004'), protocol: 'ISO14443-A' }];
      },
      async inCommunicateThru(tx) {
        const hex = fmtHexCompact(tx);
        if (activeGen === 'gen4' && hex.startsWith('CF00000000')) {
          const cmd = tx[5];
          if (cmd === 0x33) return { status: 0, data: parseHex('00 04 01 00') };
          if (cmd === 0x6A) { uidLen = tx[6] === 0x01 ? 7 : 4; return { status: 0, data: new Uint8Array([0x90, 0x00]) }; }
          if (cmd === 0xFE) { shadowMode = tx[6]; return { status: 0, data: new Uint8Array([0x90, 0x00]) }; }
          if (cmd === 0xCE) { return { status: 0, data: blocks[tx[6]] }; }
          if (cmd === 0xCD) { blocks[tx[6]] = tx.slice(7, 23); return { status: 0, data: new Uint8Array([0x90, 0x00]) }; }
        }
        if (activeGen === 'gen3') {
          if (hex.startsWith('90FBCCCC')) return { status: 0, data: concatBytes(blocks[0], parseHex('90 00')) };
          if (hex.startsWith('90F0CCCC10')) {
            blocks[0] = tx.slice(5, 21);
            return { status: 0, data: parseHex('90 00') };
          }
        }
        return { status: 0x01, data: new Uint8Array(0) };
      },
      async inDataExchange(_tg, tx) {
        const hex = fmtHexCompact(tx);
        if (activeGen === 'gen4' && hex.startsWith('CF00000000')) {
          const cmd = tx[5];
          if (cmd === 0x33) return { status: 0, data: parseHex('00 04 01 00') };
          if (cmd === 0x6A) { uidLen = tx[6] === 0x01 ? 7 : 4; return { status: 0, data: new Uint8Array([0x90, 0x00]) }; }
          if (cmd === 0xFE) { shadowMode = tx[6]; return { status: 0, data: new Uint8Array([0x90, 0x00]) }; }
          if (cmd === 0xCE) { return { status: 0, data: blocks[tx[6]] }; }
          if (cmd === 0xCD) { blocks[tx[6]] = tx.slice(7, 23); return { status: 0, data: new Uint8Array([0x90, 0x00]) }; }
        }
        if (tx[0] === 0x60 || tx[0] === 0x61) return { status: 0, data: new Uint8Array(0) };
        if (tx[0] === 0x30) return { status: 0, data: blocks[tx[1]] };
        if (tx[0] === 0xA0) { blocks[tx[1]] = tx.slice(2, 18); return { status: 0, data: new Uint8Array(0) }; }
        if (activeGen === 'gen3' && tx[0] === 0x90 && tx[1] === 0xF0) {
          if (tx[4] === 0x00) return { status: 0, data: concatBytes(blocks[0], parseHex('90 00')) };
          blocks[0] = tx.slice(5, 21);
          return { status: 0, data: parseHex('90 00') };
        }
        return { status: 0x01, data: new Uint8Array(0) };
      },
    };

    const mgr = new TagManager(magicDrv);

    // Gen4 probe, 7-byte UID configuration, dump, trailer guard, and full clone
    const p4 = await mgr.probeMagicCard({ gen4PasswordHex: '00000000' });
    assert.equal(p4.detected, 'gen4');

    await mgr.configureGen4Magic({ passwordHex: '00000000', uidLength: 7, shadowMode: 1 });
    assert.equal(uidLen, 7);
    assert.equal(shadowMode, 1);

    const dumped = await mgr.dumpGen4Magic({ passwordHex: '00000000', totalBlocks: 64 });
    assert.equal(dumped.family, 'mifare_classic');
    assert.equal(dumped.sectors.length, 16);

    // Corrupt trailer access bits must be rejected on Gen4 block write
    await assert.rejects(
      () => mgr.writeGen4Block(3, '00000000000000000069000000000000', { passwordHex: '00000000' }),
      /access bits/i,
    );

    // Valid source 1K clone onto Gen4 and Gen3
    uidLen = 4;
    const srcRaw = new Uint8Array(1024);
    srcRaw.set(parseHex('DE AD BE EF 22 08 04 00 C4 03 00 00 00 00 00 12'), 0);
    for (let s = 0; s < 16; s++) {
      srcRaw.set(buildSectorTrailer({ keyAHex: 'A0A1A2A3A4A5', keyBHex: 'B0B1B2B3B4B5' }), (s * 4 + 3) * 16);
    }
    const srcTag = importRawBinary(srcRaw, 'source_1k.mfd');
    const c4 = await mgr.cloneMifareClassicFull(srcTag, { mode: 'gen4', gen4PasswordHex: '00000000' });
    assert.equal(c4.blocksWritten, 64);
    assert.equal(fmtHexCompact(blocks[0].slice(0, 4)), 'DEADBEEF');

    activeGen = 'gen3';
    const p3 = await mgr.probeMagicCard();
    assert.equal(p3.detected, 'gen3');
    const c3 = await mgr.cloneMifareClassicFull(srcTag, { mode: 'gen3', keyHex: 'FFFFFFFFFFFF' });
    assert.equal(c3.blocksWritten, 64);
  });
});

describe('Suite 40: Raw InCommunicateThru Layer-2/3 Drivers (ST25TB, SR176, ASK CTS, PicoPass 14B, CryptoRF, Innovatron B-Prime & Kovio NFC Barcode)', () => {
  it('reads, writes NDEF, edits blocks inline, and guards OTP/Counter/System blocks on ST25TB via InCommunicateThru', async () => {
    const { MockThruTarget } = await import('../js/thru_drivers.js');
    const mock = new MockThruTarget('st25tb');
    const drv = mock.createMockDriver();
    const mgr = new TagManager(drv);

    // 1. Live writeNdef auto-detects ST25TB over InCommunicateThru and writes NDEF TLV into blocks 7..15
    const wr = await mgr.writeNdef([{ kind: 'uri', prefix: 'https://', uri: 'field532.dev/st' }], { timeoutMs: 250 });
    assert.ok(wr.chip.includes('ST25TB'));
    assert.equal(wr.verified, true);

    // 2. Live readTag() auto-falls back to InCommunicateThru and decodes NDEF record + System Block 255
    const tag = await mgr.readTag({ probeThru: true, timeoutMs: 250 });
    assert.equal(tag.family, 'st25tb');
    assert.equal(tag.records.length, 1);
    assert.equal(tag.records[0].full_uri, 'https://field532.dev/st');

    // 3. Memory Explorer inline writeSinglePage works on user block 14 and blocks OTP/Counter/System-255
    const pEdit = await mgr.writeSinglePage(14, 'CAFEBABE', { family: 'st25tb' });
    assert.equal(pEdit.hex, 'CA FE BA BE');
    await assert.rejects(() => mgr.writeSinglePage(5, '00000001', { family: 'st25tb' }), /counter|OTP/i);
    await assert.rejects(() => mgr.writeSinglePage(255, '0000FFFF', { family: 'st25tb' }), /System OTP|255/i);
  });

  it('reads, writes, clones, round-trips binary, and decodes Memory Explorer bits on SR176, ASK CTS512B, PicoPass 14B & CryptoRF', async () => {
    const { MockThruTarget, exportPicopass } = await import('../js/thru_drivers.js');
    const { describeType2Byte, describeType2PageRole } = await import('../js/memdocs.js');

    // 1. STMicroelectronics SR176 (16 x 2B)
    const srMock = new MockThruTarget('sr176', { lockByte: 0x03 });
    const srMgr = new TagManager(srMock.createMockDriver());
    const srTag = await srMgr.readThruTag('sr176');
    assert.equal(srTag.family, 'sr176');
    assert.equal(srTag.pages.length, 16);
    await srMgr.writeSinglePage(4, 'BEEF', { family: 'sr176' });
    await assert.rejects(() => srMgr.writeSinglePage(0, '1122', { family: 'sr176' }), /UID|read-only/i);
    await assert.rejects(() => srMgr.writeSinglePage(15, '42FF', { family: 'sr176' }), /Lock|OTP/i);

    const srUpdated = await srMgr.readThruTag('sr176');
    assert.equal(srUpdated.pages[4].hex, 'BE EF');
    const srBin32 = exportRawBinary(srUpdated);
    assert.equal(srBin32.length, 32);
    const srReimp = importRawBinary(srBin32, 'dump_sr176.bin');
    assert.equal(srReimp.family, 'sr176');
    assert.equal(srReimp.pages[4].hex, 'BE EF');
    const srLockDoc = describeType2Byte(srReimp, 15, 1);
    assert.equal(srLockDoc.bits.length, 8);
    assert.equal(describeType2PageRole(srReimp, 15, 'lock'), 'lock · ChipID+OTP');

    // 2. ASK CTS512B C-Ticket (64B) + disambiguation against 64B MIFARE Ultralight
    const ctsMock = new MockThruTarget('cts512b');
    const ctsMgr = new TagManager(ctsMock.createMockDriver());
    await ctsMgr.writeSinglePage(4, 'A1B2C3D4', { family: 'cts' });
    const ctsTag = await ctsMgr.readThruTag('cts');
    assert.equal(ctsTag.family, 'cts');
    assert.equal(ctsTag.pages[4].hex, 'A1 B2 C3 D4');
    const ctsBin = exportRawBinary(ctsTag);
    assert.equal(ctsBin.length, 64);
    assert.equal(importRawBinary(ctsBin, 'ticket_cts512b.bin').family, 'cts');

    // Valid 64B MIFARE Ultralight with valid Type 2 BCC0/BCC1 MUST still import as type2, never cts!
    const validUl64 = new Uint8Array(64);
    validUl64.set(parseHex('04 11 22 BB 33 44 55 66 44 48 00 00 E1 10 06 00'), 0); // BCC0=0x88^04^11^22=0xBB, BCC1=33^44^55^66=0x44
    assert.equal(importRawBinary(validUl64, 'ultralight_64b.bin').family, 'type2');

    // 3. HID PicoPass / iCLASS (ISO 14443B-2 BPSK) + .picopass round-trip + cloneThruTag
    const ppMock = new MockThruTarget('picopass');
    const ppMgr = new TagManager(ppMock.createMockDriver());
    await ppMgr.writeSinglePage(8, '0102030405060708', { family: 'picopass' });
    const ppTag = await ppMgr.readThruTag('picopass');
    assert.equal(ppTag.family, 'picopass');
    assert.equal(ppTag.pages.find((p) => p.page === 8).hex, '01 02 03 04 05 06 07 08');
    const ppText = exportPicopass(ppTag);
    const ppReimp = importPicopass(ppText);
    assert.equal(ppReimp.family, 'picopass');
    assert.equal(ppReimp.pages.find((p) => p.page === 8).hex, '01 02 03 04 05 06 07 08');

    const ppBlankMock = new MockThruTarget('picopass');
    const ppBlankMgr = new TagManager(ppBlankMock.createMockDriver());
    const ppCloned = await ppBlankMgr.cloneThruTag(ppTag);
    assert.ok(ppCloned.blocks_written >= 10);

    // 4. Atmel / Microchip CryptoRF AT88RF04C (4 x 64B User Zones + 16B System Zone 0xB6)
    const crfMock = new MockThruTarget('cryptorf');
    const crfMgr = new TagManager(crfMock.createMockDriver());
    await crfMgr.writeSinglePage(18, 'DEADBEEF', { family: 'cryptorf' }); // Zone 1 page 2
    const crfTag = await crfMgr.readThruTag('cryptorf');
    assert.equal(crfTag.family, 'cryptorf');
    assert.equal(crfTag.pages[18].hex, 'DE AD BE EF');
    const crfArDoc = describeType2Byte(crfTag, 64, 1);
    assert.ok(crfArDoc.byteName.includes('AR1'));
    const crfBin272 = exportRawBinary(crfTag);
    assert.equal(crfBin272.length, 272);
    assert.equal(importRawBinary(crfBin272, 'at88rf04c.bin').family, 'cryptorf');
  });

  it("reads Innovatron ISO 14443-B' (B-Prime Calypso) & Kovio / Thinfilm 128b/256b NFC Barcodes, enforces ROM guard & checks UI/SW bundle", async () => {
    const fsNode = await import('node:fs');
    const { MockThruTarget, buildKovioBarcodeBinary } = await import('../js/thru_drivers.js');
    const { describeType2Byte } = await import('../js/memdocs.js');

    // 1. Innovatron ISO 14443-B' (B-Prime)
    const bpMock = new MockThruTarget('b_prime');
    const bpMgr = new TagManager(bpMock.createMockDriver());
    const bpTag = await bpMgr.readThruTag('b_prime');
    assert.equal(bpTag.family, 'b_prime');
    assert.ok(bpTag.b_prime.atrHex.length >= 11);
    assert.ok(bpTag.pages.length >= 2);
    const bpByteDoc = describeType2Byte(bpTag, 0, 0);
    assert.ok(bpByteDoc.title.includes("ISO 14443-B'"));

    // 2. Kovio / Thinfilm NFC Barcode (128-bit & 256-bit)
    const kvMock = new MockThruTarget('kovio', { url: 'https://field532.dev', bitSize: 128 });
    const kvMgr = new TagManager(kvMock.createMockDriver());
    const kvTag = await kvMgr.readThruTag('kovio');
    assert.equal(kvTag.family, 'kovio');
    assert.equal(kvTag.writable, false);
    assert.equal(kvTag.locked, true);
    assert.equal(kvTag.kovio.crcValid, true);
    assert.equal(kvTag.records.length, 1);
    assert.equal(kvTag.records[0].full_uri, 'https://field532.dev');

    // writeNdef & writeSinglePage must refuse ROM writes on Kovio NFC Barcode
    await assert.rejects(() => kvMgr.writeNdef([{ kind: 'text', lang: 'en', text: 'x' }], { timeoutMs: 250 }), /Kovio.*read-only/i);
    await assert.rejects(() => kvMgr.writeSinglePage(1, '11223344', { family: 'kovio' }), /Kovio.*ROM/i);

    const kv256 = buildKovioBarcodeBinary({ url: 'https://ajrisi.github.io/field532', bitSize: 256 });
    assert.equal(kv256.length, 32);
    const kv256Tag = importRawBinary(kv256, 'kovio_256.bin');
    assert.equal(kv256Tag.family, 'kovio');
    assert.equal(kv256Tag.kovio.bitLength, 256);
    assert.equal(kv256Tag.kovio.crcValid, true);
    const kvMfgDoc = describeType2Byte(kv256Tag, 0, 0);
    assert.equal(kvMfgDoc.bits.length, 2);
    assert.ok(kvMfgDoc.byteDesc.includes('Kovio / Thinfilm'));

    // 3. UI, Service Worker, Singlefile & Zero-Emoji verification
    const html = fsNode.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const appJs = fsNode.readFileSync(new URL('../js/app.js', import.meta.url), 'utf8');
    const thruJs = fsNode.readFileSync(new URL('../js/thru_drivers.js', import.meta.url), 'utf8');
    const swJs = fsNode.readFileSync(new URL('../sw.js', import.meta.url), 'utf8');
    const buildPy = fsNode.readFileSync(new URL('../build_singlefile.py', import.meta.url), 'utf8');

    assert.ok(swJs.includes("'./js/thru_drivers.js'"));
    assert.ok(buildPy.includes('"js/thru_drivers.js"'));
    assert.ok(html.includes("toggleCloneCard('clone_thru')"));
    assert.ok(html.includes('canInlineEditPage(lastTag, p)'));
    assert.ok(appJs.includes('multiTargets.length > 1'));
    assert.ok(CHIP_DOCS['NTAG 424 DNA TagTamper']);
    assert.ok(CHIP_DOCS['OSPT CIPURSE Transit Smartcard']);
    assert.ok(CHIP_DOCS['Kovio / Thinfilm NFC Barcode (128-bit)']);
    assert.equal(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u.test(thruJs), false);
  });
});

describe('Suite 41: Extended Gaming & Arcade Tags (Pokemon Rumble U MIFARE Ultralight C & Sega Aime / Banapassport MIFARE Classic 1K)', () => {
  it('classifies, encodes, and decodes Memory Explorer bytes for Nintendo Pokemon Rumble U 192B MIFARE Ultralight C figures', async () => {
    const {
      encodePokemonRumbleUPages,
    } = await import('../js/gaming_forensics.js');
    const { describeType2Byte, describeType2PageRole } = await import('../js/memdocs.js');

    // Build 192B (48-page) MIFARE Ultralight C dump matching Pokemon Rumble U Pikachu (#025, Power 100)
    const dump192 = new Uint8Array(192);
    // Pages 0..2: 7B UID 04 52 55 4D 42 4C 45 with valid BCC0 0x8B and BCC1 0x06
    dump192.set(parseHex('04 52 55 8B 4D 42 4C 45 06 48 00 00'), 0);
    // Page 3 (CC): 00 00 00 00 (non-NDEF)
    const encoded = encodePokemonRumbleUPages({ speciesId: 0x0019, variant: 0x0001, power: 100, trait: 0 });
    dump192.set(encoded.rawBytes, 16); // Pages 4..9
    dump192[42 * 4] = 0x30; // Ultralight C AUTH0 = 0x30 (open)

    const tag = importRawBinary(dump192, 'pokemon_rumble_u_figure_mfuc_192b.bin');
    assert.equal(tag.family, 'type2');
    assert.equal(tag.chip, 'MIFARE Ultralight C');
    assert.ok(tag.proprietary_tag);
    assert.equal(tag.proprietary_tag.kind, 'gaming_pokemon_rumble_u');
    assert.equal(tag.proprietary_tag.is_gaming, true);
    assert.equal(tag.proprietary_tag.pokemon_rumble_u.species_id, 0x0019);
    assert.equal(tag.proprietary_tag.pokemon_rumble_u.species_name, 'Pikachu (#025)');
    assert.equal(tag.proprietary_tag.pokemon_rumble_u.power, 100);

    // Memory Explorer page roles & byte decoders
    assert.equal(describeType2PageRole(tag, 4, 'user'), 'user · Rumble Magic');
    assert.equal(describeType2PageRole(tag, 8, 'user'), 'user · Dex / Form');
    assert.equal(describeType2PageRole(tag, 9, 'user'), 'user · Power/Trait');
    const p8Doc = describeType2Byte(tag, 8, 1);
    assert.ok(p8Doc.title.includes('Pokemon Rumble U'));
    assert.ok(p8Doc.byteDesc.includes('Pikachu (#025)'));
    const p9Doc = describeType2Byte(tag, 9, 1);
    assert.ok(p9Doc.byteDesc.includes('100'));
  });

  it('provisions, reads with automatic WCCFv2 Key A unlock, and inspects Sega Aime / Bandai Namco Banapassport MIFARE Classic 1K cards', async () => {
    const {
      SEGA_AIME_KEY_A, encodeSegaAimeBlock2, decodeSegaAimeBlock2, formatAimeAccessCode,
    } = await import('../js/gaming_forensics.js');
    const { describeMifareClassicByte, describeMifareBlockRole } = await import('../js/memdocs.js');

    // Validation & BCD codec checks
    assert.throws(() => encodeSegaAimeBlock2('12345'), /20 decimal digits/);
    assert.throws(() => encodeSegaAimeBlock2('0000-0000-0000-0000-0000'), /all zeros/);
    const b2 = encodeSegaAimeBlock2('1234-5678-9012-3456-7890');
    assert.equal(fmtHex(b2), '00 00 00 00 00 00 12 34 56 78 90 12 34 56 78 90');
    const dec = decodeSegaAimeBlock2(b2);
    assert.equal(dec.formatted, formatAimeAccessCode('12345678901234567890'));

    // Build stateful mock MIFARE Classic 1K card enforcing actual per-sector Key A authentication
    const uid4 = parseHex('A1 3E 53 20');
    const blocks = Array.from({ length: 64 }, () => new Uint8Array(16));
    blocks[0].set(parseHex('A1 3E 53 20 EC 08 04 00 62 63 64 65 66 67 68 69'));
    for (let sec = 0; sec < 16; sec++) {
      blocks[sec * 4 + 3].set(parseHex('FF FF FF FF FF FF FF 07 80 69 FF FF FF FF FF FF'));
    }
    let authedSector = -1;
    const tr = new MockPN532Transport(null);
    const origWrite = tr.write.bind(tr);
    tr.write = async (bytes) => {
      let frame;
      try { frame = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = frame.payload[0];
      if (cmd === CMD_IN_LIST_PASSIVE_TARGET) {
        authedSector = -1;
        tr._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 0x00, 0x04, 0x08, 0x04]), uid4));
        return;
      }
      if (cmd === CMD_IN_DATA_EXCHANGE) {
        const sub = frame.payload[2];
        const blk = frame.payload[3];
        const sec = Math.floor(blk / 4);
        if (sub === 0x60 || sub === 0x61) {
          const presentedKey = frame.payload.slice(4, 10);
          const trailer = blocks[sec * 4 + 3];
          const storedKey = sub === 0x60 ? trailer.slice(0, 6) : trailer.slice(10, 16);
          if (equalBytes(presentedKey, storedKey)) {
            authedSector = sec;
            tr._enqueue(cmd, new Uint8Array([0x00]));
          } else {
            authedSector = -1;
            tr._enqueue(cmd, new Uint8Array([0x14]));
          }
          return;
        }
        if (sub === 0x30) {
          if (authedSector !== sec) {
            tr._enqueue(cmd, new Uint8Array([0x14]));
            return;
          }
          const out = new Uint8Array(blocks[blk]);
          if (blk % 4 === 3) out.fill(0x00, 0, 6); // Hardware masks Key A on read
          tr._enqueue(cmd, concatBytes(new Uint8Array([0x00]), out));
          return;
        }
        if (sub === 0xA0) {
          if (authedSector !== sec) {
            tr._enqueue(cmd, new Uint8Array([0x14]));
            return;
          }
          blocks[blk] = new Uint8Array(frame.payload.slice(4, 20));
          tr._enqueue(cmd, new Uint8Array([0x00]));
          return;
        }
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(tr);
    const mgr = new TagManager(drv);

    // Provision blank FFFFFFFFFFFF card -> Sega Aime ("WCCFv2" Key A + 20-digit BCD Access Code)
    const prov = await mgr.provisionSegaAimeCard({
      accessCode: '1234-5678-9012-3456-7890',
      currentKeyHex: 'FFFFFFFFFFFF',
    });
    assert.equal(prov.verified, true);
    assert.equal(prov.keyAHex, SEGA_AIME_KEY_A);
    assert.equal(prov.accessCodeFormatted, '1234-5678-9012-3456-7890');

    // Live readTag() must automatically unlock Sector 0 via DEFAULT_MIFARE_KEYS ("574343467632")
    const scanned = await mgr.readTag();
    await drv.disconnect();

    assert.equal(scanned.family, 'mifare_classic');
    assert.equal(scanned.sectors[0].authed, true);
    assert.equal(scanned.sectors[0].key_a, '574343467632');
    assert.ok(scanned.proprietary_tag);
    assert.equal(scanned.proprietary_tag.kind, 'gaming_sega_aime');
    assert.equal(scanned.proprietary_tag.sega_aime.access_code_formatted, '1234-5678-9012-3456-7890');

    // Memory Explorer BCD nibble bitfields & WCCFv2 trailer role
    assert.equal(describeMifareBlockRole(scanned, 0, 2, false), '20d Access ID');
    assert.equal(describeMifareBlockRole(scanned, 0, 3, true), 'WCCFv2 Key');
    const bcdByteDoc = describeMifareClassicByte(scanned, 0, 2, 6);
    assert.equal(bcdByteDoc.bits.length, 2);
    assert.ok(bcdByteDoc.byteDesc.includes("1234-5678-9012-3456-7890"));
  });
});

describe('Suite 42: NFCIP-1 LLCP 1.1 + SNEP v1.0 Beam/Receiver, Proxmark3 .trace Timeline + .pcap, .dfc DESFire Credential & Flipper Aux Resources', () => {
  it('encodes/decodes LLCP 1.1 + SNEP v1.0 frames, beams & receives single and multi-fragment NDEF over DEP, and decodes Memory Explorer bits', async () => {
    const {
      buildLlcpGeneralBytes, parseLlcpGeneralBytes,
      buildLlcpSnepPutFrame, MockSnepPeer,
    } = await import('../js/p2p_link.js');
    const { buildStructuredMemorySections, describeStructuredMemoryByte } = await import('../js/memdocs.js');

    // 1. General Bytes 46 66 6D round-trip
    const gb = buildLlcpGeneralBytes({ miux: 120 });
    const parsedGb = parseLlcpGeneralBytes(gb);
    assert.equal(parsedGb.valid, true);
    assert.equal(parsedGb.versionStr, '1.1');
    assert.equal(parsedGb.miu, 248);
    assert.equal(parsedGb.snepAdvertised, true);

    // 2. Wire-exact 39B capture import + binary round-trip + Memory Explorer bit breakdown
    const exact39 = parseHex('13 20 00 10 02 00 00 00 1E D1 01 1A 55 04 61 6A 72 69 73 69 2E 67 69 74 68 75 62 2E 69 6F 2F 66 69 65 6C 64 35 33 32');
    const capTag = importRawBinary(exact39, 'llcp_snep_put_ndef_beam.bin');
    assert.equal(capTag.family, 'p2p_snep');
    assert.equal(capTag.p2p_snep.dsap, 0x04);
    assert.equal(capTag.p2p_snep.ssap, 0x20);
    assert.equal(capTag.p2p_snep.ptype, 0x0C);
    assert.equal(capTag.p2p_snep.snep_code_name, 'PUT');
    assert.equal(capTag.records.length, 1);
    assert.equal(capTag.records[0].full_uri, 'https://ajrisi.github.io/field532');
    assert.ok(equalBytes(exportRawBinary(capTag), exact39));
    assert.ok(equalBytes(buildLlcpSnepPutFrame([{ kind: 'uri', prefix: 'https://', uri: 'ajrisi.github.io/field532' }]), exact39));

    const snepSecs = buildStructuredMemorySections(capTag);
    assert.equal(snepSecs.length, 1);
    assert.equal(snepSecs[0].id, 't_snep_wire');
    const llcpB0 = describeStructuredMemoryByte(capTag, 't_snep_wire', 0, 0);
    assert.ok(llcpB0.bits.some((b) => b.name === 'DSAP' && b.meaning.includes('urn:nfc:sn:snep')));
    const snepVerDoc = describeStructuredMemoryByte(capTag, 't_snep_wire', 0, 3);
    assert.ok(snepVerDoc.byteName.includes('SNEP Version'));
    const ndefHdrDoc = describeStructuredMemoryByte(capTag, 't_snep_wire', 0, 9);
    assert.ok(ndefHdrDoc.bits.some((b) => b.name === 'MB' && b.active));

    // 3. Live Initiator pushSnepNdefOverDep (multi-fragment > 48B MIU exercising SNEP Continue 0x80 -> Success 0x81)
    const largeText = 'Field532 Air-Gapped SNEP v1.0 Fragmented Beam Test '.repeat(4);
    const mockTargetPeer = new MockSnepPeer({ miu: 64 });
    const pushMgr = new TagManager(mockTargetPeer);
    const pushRes = await pushMgr.beamSnepNdef([{ kind: 'text', lang: 'en', text: largeText }], {
      baudCode: 2,
      activeMode: true,
      maxFragmentBytes: 60,
    });
    assert.equal(pushRes.responseCode, 0x81);
    assert.ok(pushRes.fragments >= 3);
    assert.equal(mockTargetPeer.receivedFragments, pushRes.fragments);

    // 4. Live Target receiveSnepNdefOverDep (multi-fragment reassembly -> Continue 0x80 -> Success 0x81 -> Read Tab tag)
    const expectedNdef = encodeRecords([{ kind: 'uri', prefix: 'https://', uri: 'field532.dev/snep-multi-fragment-test-payload-0123456789ABCDEF' }]);
    const mockInitPeer = new MockSnepPeer({ beamNdefBytes: expectedNdef, fragmentPushSize: 28 });
    const rxMgr = new TagManager(mockInitPeer);
    const rxRes = await rxMgr.receiveSnepNdef();
    assert.ok(rxRes.fragments >= 2);
    assert.equal(rxRes.records.length, 1);
    assert.equal(rxRes.records[0].full_uri, 'https://field532.dev/snep-multi-fragment-test-payload-0123456789ABCDEF');
    assert.equal(rxRes.tag.family, 'p2p_snep');
  });

  it('imports Proxmark3 .trace RF wire captures, exports Wireshark .pcap, imports .dfc DESFire Credentials, parses Flipper auxiliary resources & builds singlefile cleanly', async () => {
    const fsNode = await import('node:fs');
    const cpNode = await import('node:child_process');
    const {
      importProxmarkTrace, importDesfireDfc, parseFlipperAuxiliaryResource,
    } = await import('../js/tags.js');
    const { buildPcapFromRfTrace } = await import('../js/forensics_lab.js');
    const { buildStructuredMemorySections, describeStructuredMemoryByte } = await import('../js/memdocs.js');

    // 1. Construct binary Proxmark3 .trace capture (WUPA -> ATQA -> CL1 Select -> RATS -> ATS -> ISO-DEP SELECT HID Seos -> 9000)
    const packTraceRecord = (ts, dur, isResp, hexStr) => {
      const data = parseHex(hexStr);
      const pLen = Math.ceil(data.length / 8);
      const rec = new Uint8Array(8 + data.length + pLen);
      const dv = new DataView(rec.buffer);
      dv.setUint32(0, ts >>> 0, true);
      dv.setUint16(4, dur & 0xFFFF, true);
      dv.setUint16(6, (data.length & 0x7FFF) | (isResp ? 0x8000 : 0), true);
      rec.set(data, 8);
      return rec;
    };
    const traceBin = concatBytes(
      packTraceRecord(1000, 992, false, '52'),
      packTraceRecord(3100, 2368, true, '04 00'),
      packTraceRecord(8000, 10528, false, '93 70 A1 B2 C3 D4 06 11 22'),
      packTraceRecord(20000, 3500, true, '20 FC 70'),
      packTraceRecord(28000, 4000, false, 'E0 80 31 73'),
      packTraceRecord(35000, 6000, true, '05 78 80 71 02 4A B3'),
      packTraceRecord(48000, 18000, false, '02 00 A4 04 00 0A A0 00 00 04 40 00 01 01 00 01 00 C1 D2'),
      packTraceRecord(72000, 9000, true, '02 6F 04 84 02 01 01 90 00 E3 F4'),
    );
    const traceTag = importProxmarkTrace(traceBin, 'hf_seos_sniff.trace');
    assert.equal(traceTag.family, 'rf_trace');
    assert.equal(traceTag.uid, 'A1 B2 C3 D4');
    assert.equal(traceTag.atqa, '00 04');
    assert.equal(traceTag.sak, '0x20');
    assert.equal(traceTag.rf_trace.packetCount, 8);
    assert.equal(traceTag.rf_trace.readerFrames, 4);
    assert.equal(traceTag.rf_trace.tagFrames, 4);
    assert.ok(traceTag.rf_trace.aidsProbed.includes('A0000004400001010001'));
    assert.ok(traceTag.rf_trace.inferredTarget.includes('Seos'));

    // Memory Explorer PCB & CRC inspection on rf_trace
    const trSecs = buildStructuredMemorySections(traceTag);
    assert.equal(trSecs.length, 1);
    assert.equal(trSecs[0].id, 't_rf_trace');
    const pcbDoc = describeStructuredMemoryByte(traceTag, 't_rf_trace', 6, 0);
    assert.ok(pcbDoc.byteName.includes('ISO-DEP PCB'));
    assert.ok(pcbDoc.bits.some((b) => b.name === 'BLK_TYPE'));

    // Wireshark libpcap v2.4 export from .trace
    const pcap = buildPcapFromRfTrace(traceTag);
    const pdv = new DataView(pcap.buffer, pcap.byteOffset, pcap.byteLength);
    assert.equal(pdv.getUint32(0, true), 0xA1B2C3D4);
    assert.equal(pdv.getUint32(20, true), 147); // DLT_USER0
    assert.equal(pcap[24 + 16], 0xF5);
    assert.equal(pcap[24 + 17], 0x32);

    // Truncated .trace buffer must throw cleanly
    assert.throws(() => importProxmarkTrace(traceBin.subarray(0, traceBin.length - 2)), /Malformed|Trailing/i);

    // 2. Proxmark3 / Iceman .dfc DESFire Credential importer
    const dfcSample = [
      'Filetype: DFC Credential',
      'Version: 4',
      'Card Generation: EV1',
      'Card Storage: 4096',
      'UID: 04 E9 34 D9 3D 30 9F',
      'PICC Key Settings 1: 0F',
      'PICC Key Settings 2: 01',
      'PICC Authentication Mode: D40',
      'Application Count: 1',
      'Application 00 AID: 53 49 4F',
      'Application 00 Key Settings 1: 0B',
      'Application 00 Key Settings 2: 04',
      'Application 00 Authentication Mode: D40',
      'Application 00 Key 00: FE 2C 2A DA 64 0E EC 3C 7A 62 A4 48 44 80 AA B2',
      'Application 00 File 00 Number: 0F',
      'Application 00 File 00 Type: Standard Data',
      'Application 00 File 00 Communication Settings: 01',
      'Application 00 File 00 Access Rights: 12 30',
      'Application 00 File 00 Size: 8',
      'Application 00 File 00 Data: 30 06 81 04 DE AD BE EF',
      'Application 00 File 00 Data Complete: 1',
    ].join('\n');
    const dfcTag = importDesfireDfc(dfcSample, 'H10301-sample.dfc');
    assert.equal(dfcTag.family, 'desfire');
    assert.equal(dfcTag.uid, '04 E9 34 D9 3D 30 9F');
    assert.deepEqual(dfcTag.desfire.aids, ['53494F']);
    assert.equal(dfcTag.desfire.dfc.keyCount, 1);
    assert.equal(dfcTag.desfire.apps[0].files[0].id, 15);
    const dfcSecs = buildStructuredMemorySections(dfcTag);
    assert.ok(dfcSecs.some((s) => s.id === 't4_df_53494F_f15'));

    // 3. Flipper Auxiliary Resources (keep importFlipperNfc strict!)
    const auxAid = parseFlipperAuxiliaryResource('Filetype: Flipper EMV resources\nVersion: 1\nA0000000031010: VISA Classic\n');
    assert.equal(auxAid.kind, 'flipper_emv_resources');
    assert.equal(auxAid.count, 1);
    const auxTest = parseFlipperAuxiliaryResource('Filetype: Flipper NFC test\nVersion: 1\nData length: 2\nPlain data: 14 d8\nTimings length: 3\nTimings: 37 37 641\n');
    assert.equal(auxTest.kind, 'flipper_nfc_test');
    assert.equal(auxTest.plainDataHex, '14 D8');
    assert.deepEqual(auxTest.timings, [37, 37, 641]);
    assert.throws(() => importFlipperNfc('Filetype: Flipper NFC resources\nVersion: 1\n0000: Whirlwind\n'), /Unsupported Flipper file type/);

    // 4. Verify single-file bundle builds cleanly and zero emojis exist in modified JS files
    const repoRoot = new URL('..', import.meta.url).pathname;
    cpNode.execFileSync('python3', ['build_singlefile.py'], { cwd: repoRoot });
    const distHtml = fsNode.readFileSync(new URL('../dist/index.html', import.meta.url), 'utf8');
    assert.ok(distHtml.includes('16. NFCIP-1 Peer-to-Peer LLCP / SNEP NDEF Beam'));
    assert.ok(distHtml.includes('RF Packet Trace Timeline'));
    const iifeMatch = distHtml.match(/<script>\n(\(\(\) => \{[\s\S]*?\n\}\)\(\);)\n<\/script>/);
    assert.ok(iifeMatch && iifeMatch[1].length > 100000, 'Expected concatenated singlefile IIFE script');
    assert.doesNotThrow(() => new Function('if (false) { ' + iifeMatch[1] + ' }'), 'Concatenated singlefile IIFE must have zero syntax or duplicate top-level identifier collisions');

    for (const rel of ['js/constants.js', 'js/gaming_forensics.js', 'js/p2p_link.js', 'js/forensics_lab.js', 'js/ntag22x.js', 'js/thru_drivers.js', 'js/ndefdocs.js']) {
      const content = fsNode.readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8');
      assert.equal(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u.test(content), false, `Unexpected emoji in ${rel}`);
    }
  });
});

describe('Suite 43: Chip Documentation, Tooltip Coverage, DESFire/MIFARE Plus Import Normalization & Clean Terminology Audit', () => {
  it('verifies complete CHIP_DOCS/TAG_FAMILY_DOCS coverage, DESFire/MIFARE Plus UI field completeness, Flipper export guards, HTML tooltips & README layout', async () => {
    const fsNode = await import('node:fs');
    const { importDesfireDfc } = await import('../js/tags.js');
    // 1. Every NTAG_PROFILES chip name must have a dedicated CHIP_DOCS entry
    for (const chipKey of Object.keys(NTAG_PROFILES)) {
      const profName = NTAG_PROFILES[chipKey]?.name || chipKey;
      assert.ok(CHIP_DOCS[chipKey] || CHIP_DOCS[profName], `Missing CHIP_DOCS entry for NTAG_PROFILES.${chipKey} (${profName})`);
    }
    // Every supported tag family must have TAG_FAMILY_DOCS
    for (const fam of [
      'type1', 'type2', 'type3', 'type4', 'type5', 'mifare_classic', 'desfire',
      'st25tb', 'picopass', 'iso14443_3a', 'iso14443_3b', 'sr176', 'cts',
      'cryptorf', 'b_prime', 'kovio', 'ndef', 'p2p_snep', 'rf_trace',
    ]) {
      assert.ok(TAG_FAMILY_DOCS[fam] && TAG_FAMILY_DOCS[fam].length > 30, `Missing TAG_FAMILY_DOCS.${fam}`);
    }

    // 2. Imported DESFire formats (.dfc, Flipper .nfc, PM3 JSON, Metrodroid JSON) must populate all Read Tab DESFire fields cleanly
    const dfcTag = importDesfireDfc([
      'Filetype: DFC Credential',
      'Version: 4',
      'Card Generation: EV2',
      'Card Storage: 4096',
      'UID: 04 11 22 33 44 55 66',
      'UID Provenance: real',
      'PICC Key Settings 1: 0F',
      'PICC Key Settings 2: 81',
      'PICC Authentication Mode: AES',
      'Application 00 AID: 01 02 03',
      'Application 00 Key Settings 1: 0F',
      'Application 00 Key Settings 2: 83',
      'Application 00 Authentication Mode: AES',
      'Application 00 File 00 Number: 01',
      'Application 00 File 00 Type: Standard Data',
      'Application 00 File 00 Communication Settings: 03',
      'Application 00 File 00 Access Rights: 12 30',
      'Application 00 File 00 Size: 16',
      'Application 00 File 00 Data: 00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF',
    ].join('\n'), 'audit.dfc');

    const flpDf = importFlipperNfc([
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: Mifare DESFire',
      'UID: 04 AA BB CC DD EE FF',
      'ATQA: 44 03',
      'SAK: 20',
      'PICC Version: 04 01 01 12 00 18 05 04 01 01 01 04 18 05 04 AA BB CC DD EE FF 11 22 33 44 55 32 24',
      'PICC Free Memory: 3584',
      'Application Count: 1',
      'Application IDs: 11 22 33',
      'Application 112233 File 00: DE AD BE EF',
    ].join('\n'));

    const pm3Df = importTagJson(JSON.stringify({
      Created: 'proxmark3',
      FileType: 'mfdes',
      Card: {
        UID: '04112233445566',
        Version: '040101010018050401010104180504112233445566AABBCCDDEE1223',
        FreeMem: 2048,
      },
      Applications: {
        AID_000001: {
          KeySettings: '0F82',
          Files: { '0': { Size: 4, Data: 'CAFEBABE' } },
        },
      },
    }));

    const mdDf = importTagJson(JSON.stringify({
      tagId: '04112233445566',
      mifareDesfire: {
        manufacturingData: '040101330018050401010104180504112233445566AABBCCDDEE1025',
        applications: {
          '4660': {
            files: {
              '0': { settings: '00031234040000', data: '01020304' },
            },
          },
        },
      },
    }));

    for (const [label, t] of [['dfc', dfcTag], ['flipper', flpDf], ['pm3', pm3Df], ['metrodroid', mdDf]]) {
      assert.ok(t.desfire, `Missing desfire on ${label}`);
      assert.equal(typeof t.desfire.hwVendor, 'string', `hwVendor missing on ${label}`);
      assert.equal(typeof t.desfire.hwVersion, 'string', `hwVersion missing on ${label}`);
      assert.equal(typeof t.desfire.swVersion, 'string', `swVersion missing on ${label}`);
      assert.equal(typeof t.desfire.storage, 'string', `storage missing on ${label}`);
      assert.equal(typeof t.desfire.batch, 'string', `batch missing on ${label}`);
      assert.equal(typeof t.desfire.production, 'string', `production missing on ${label}`);
      assert.ok(Array.isArray(t.desfire.applications) && t.desfire.applications.length === 1, `applications missing on ${label}`);
      const f0 = t.desfire.applications[0].files[0];
      assert.ok(f0 && f0.type && f0.comm && f0.access, `Normalized file metadata missing on ${label}`);
    }

    // Flipper MIFARE Plus import must include detail & aesEnforced
    const flpPlus = importFlipperNfc([
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: Mifare Plus',
      'UID: 04 12 34 56 78 9A BC',
      'ATQA: 44 00',
      'SAK: 20',
      'Security Level: SL3',
      'Card Type: Plus X',
      'Memory Size: 4K',
    ].join('\n'));
    assert.equal(flpPlus.security_card.mifare_plus.aesEnforced, true);
    assert.match(flpPlus.security_card.mifare_plus.detail, /AES-128 ISO 14443-4/);

    // 3. Flipper export capability guard
    assert.equal(canExportFlipperNfc({ family: 'type2' }), true);
    assert.equal(canExportFlipperNfc({ family: 'st25tb' }), true);
    assert.equal(canExportFlipperNfc({ family: 'desfire' }), true);
    assert.equal(canExportFlipperNfc({ family: 'rf_trace' }), false);
    assert.equal(canExportFlipperNfc({ family: 'p2p_snep' }), false);
    assert.equal(canExportFlipperNfc({ family: 'kovio' }), false);
    assert.equal(canExportFlipperNfc({ family: 'picopass' }), false);

    // 4. HTML & README structural invariants
    const htmlTxt = fsNode.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    assert.ok(htmlTxt.includes('lastTag.counter !== null && lastTag.counter !== undefined'));
    assert.ok(htmlTxt.includes('lastTag.desfire.freeMemory !== null && lastTag.desfire.freeMemory !== undefined'));
    assert.ok(htmlTxt.includes('canExportFlipper(lastTag)'));
    assert.ok(htmlTxt.includes('openAimeProvisioner()'));
    assert.ok(htmlTxt.includes('openUlAesLab()'));
    assert.ok(htmlTxt.includes('openDesfireLab()'));
    assert.ok(htmlTxt.includes('openBacLab()'));

    // Clone & Tools includes Card #17 Magic Card Detector & Soft-Bricked Tag Unbricker cleanly
    const cloneStart = htmlTxt.indexOf("tab==='clone'");
    const emuStart = htmlTxt.indexOf("tab==='emulate'", cloneStart);
    const cloneHtml = htmlTxt.slice(cloneStart, emuStart);
    assert.ok(cloneHtml.includes('16. NFCIP-1 Peer-to-Peer LLCP / SNEP NDEF Beam'));
    assert.ok(cloneHtml.includes('17. Magic Card Detector &amp; Soft-Bricked Tag Unbricker'));
    assert.equal(cloneHtml.includes('18. '), false);

    const readmeTxt = fsNode.readFileSync(new URL('../README.md', import.meta.url), 'utf8');
    assert.ok(readmeTxt.includes('thru_drivers.js'));
    assert.equal(/\bphase\s*[-_]?\s*[0-9]+|\broadmap\b|\bper\s+user\b/i.test(readmeTxt), false, 'README.md must contain zero development-phase or internal process phrasing');
    const aboutIdx = readmeTxt.indexOf('## 12. About');
    assert.ok(aboutIdx > 0);
    assert.equal(readmeTxt.slice(aboutIdx + 12).includes('\n## '), false, 'No extra ## sections should appear after ## 12. About');

    // 5. Verify clean domain-only terminology across HTML, README, and JS modules
    const devTalkRe = /\bphase\s*[-_]?\s*[0-9]+|phase[0-9]|\broadmap\b|\bgraduated\b|\bper\s+user\b|\bas\s+requested\b/i;
    assert.equal(devTalkRe.test(htmlTxt), false, 'index.html must contain zero development-phase or roadmap phrasing');
    const jsDir = new URL('../js/', import.meta.url);
    for (const fn of fsNode.readdirSync(jsDir)) {
      if (!fn.endsWith('.js')) continue;
      const jsSrc = fsNode.readFileSync(new URL(fn, jsDir), 'utf8');
      assert.equal(devTalkRe.test(jsSrc), false, `js/${fn} must contain zero development-phase or roadmap phrasing`);
    }

    // Clean up temporary dist/ directory created by Suite 42 single-file check
    fsNode.rmSync(new URL('../dist', import.meta.url), { recursive: true, force: true });
  });
});

describe('Suite 44: NULLLAB CH343P Hardware Profile, 1.288 Mbps Turbo HSU Auto-Negotiator, Auto-Baud Reconnect & Port 7 GPIO', () => {
  it('auto-detects NULLLAB WCH CH343P (1a86:55d3) vs legacy bridges and decodes live SW1 I0/I1 DIP-switch states', async () => {
    const { detectBoardProfile, decodeDipSwitchI0I1, BAUD_RATE_CODES } = await import('../js/constants.js');

    assert.equal(BAUD_RATE_CODES[1288000], 0x08);
    const nl = detectBoardProfile({ vid: 0x1a86, pid: 0x55d3 });
    assert.equal(nl.id, 'nulllab_ch343p');
    assert.equal(nl.isNulllab, true);
    assert.equal(nl.supportsTurbo1288k, true);
    assert.equal(nl.maxRecommendedBaud, 1288000);
    assert.equal(nl.p3Routed, false);
    assert.deepEqual(nl.exposedGpioPins, ['P71', 'P72']);

    const ch9102 = detectBoardProfile({ vid: '1a86', pid: '55d4', description: 'USB Single Serial (CH343)' });
    assert.equal(ch9102.id, 'wch_ch343');
    assert.equal(ch9102.isNulllab, false);
    assert.equal(ch9102.supportsTurbo1288k, true);

    const teyleten = detectBoardProfile({ vid: '1a86', pid: '7523' });
    assert.equal(teyleten.id, 'teyleten_ch340e');
    assert.equal(teyleten.isTeyleten, true);
    assert.equal(teyleten.supportsTurbo1288k, false);
    assert.equal(teyleten.maxRecommendedBaud, 921600);
    assert.equal(teyleten.loopbackPayloadBytes, 64);
    assert.equal(teyleten.hardwiredHsu, true);

    const ch341 = detectBoardProfile({ vid: '1a86', pid: '5523' });
    assert.equal(ch341.id, 'wch_ch340');
    assert.equal(ch341.supportsTurbo1288k, false);

    const cp2102 = detectBoardProfile({ vid: 0x10c4, pid: 0xea60 });
    assert.equal(cp2102.id, 'silabs_cp210x');
    assert.equal(cp2102.maxRecommendedBaud, 921600);

    assert.equal(decodeDipSwitchI0I1(0x00).mode, 'HSU');
    assert.equal(decodeDipSwitchI0I1(0x00).warning, '');
    assert.equal(decodeDipSwitchI0I1(0x01).mode, 'I2C');
    assert.ok(decodeDipSwitchI0I1(0x01).warning.includes('[0, 0]'));
    assert.equal(decodeDipSwitchI0I1(0x02).mode, 'SPI');

    const fsNode = await import('node:fs');
    const html = fsNode.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const readme = fsNode.readFileSync(new URL('../README.md', import.meta.url), 'utf8');
    assert.ok(html.includes('autoNegotiateTurboBaud()'));
    assert.ok(html.includes('toggleGpioP7(1)'));
    assert.equal(html.includes('\u26A1'), false, 'Hardware Turbo controls must remain emoji-free');
    assert.ok(readme.includes('1,288,000 bps'));
    assert.ok(readme.includes('P71'));
    assert.ok(html.includes('lastTag.p2p_snep.snep_code_name'));
    assert.equal(html.includes('lastTag.p2p_snep.snepCodeName'), false);
    assert.ok(html.includes('pageRowUnit(lastTag)'));
    const { BOARD_PROFILES } = await import('../js/constants.js');
    for (const [bpKey, bpVal] of Object.entries(BOARD_PROFILES)) {
      assert.equal(typeof bpVal.vid, 'string', `BOARD_PROFILES.${bpKey}.vid must be a string`);
      assert.equal(typeof bpVal.pid, 'string', `BOARD_PROFILES.${bpKey}.pid must be a string`);
    }
  });

  it('negotiates 1,288,000 bps Turbo HSU on NULLLAB CH343P, steps down cleanly on simulated J2 RC bit errors, and auto-recovers 1.288M on reconnect', async () => {
    const { triggerGpioRule } = await import('../js/labs.js');

    // 1. Direct 1,288,000 bps lock on clean NULLLAB CH343P link
    const tClean = new MockPN532Transport(new MockNTAG215());
    const drv = new PN532Driver();
    await drv.connect(tClean, { usbInfo: { vid: 0x1a86, pid: 0x55d3 } });
    assert.equal(drv.boardProfile.isNulllab, true);

    const turbo = await drv.negotiateTurboBaud({ bursts: 3 });
    assert.equal(turbo.baud, 1288000);
    assert.equal(turbo.code, 0x08);
    assert.equal(turbo.speedup, 11.2);
    assert.equal(turbo.loopback.ok, true);
    assert.equal(turbo.loopback.burstsPassed, 3);
    assert.equal(drv.currentBaudRate, 1288000);
    assert.equal(tClean.pn532BaudRate, 1288000);

    // 2. Simulated capacitive loading on J2 PH2.0 causing bit errors at 1.288M -> automatically steps down and locks at 921,600 bps!
    const origWrite = tClean.write.bind(tClean);
    tClean.write = async (bytes) => {
      // Corrupt Diagnose 0x00 loopback echo only while host/PN532 are running at 1,288,000 bps
      if (tClean.baudRate === 1288000 && bytes.length > 10 && bytes[6] === 0x00 && bytes[7] === 0x00) {
        const corrupted = new Uint8Array(bytes);
        corrupted[10] ^= 0xFF;
        // Let frame checksum fail or echo mismatch: feed a valid frame with flipped echo byte
        tClean._enqueue(0x00, new Uint8Array([0x00, 0xFF, 0xAA, 0x01, 0x02]));
        return;
      }
      return origWrite(bytes);
    };
    await drv.setSerialBaudRate(115200);
    const steppedDown = await drv.negotiateTurboBaud({ bursts: 2 });
    assert.equal(steppedDown.baud, 921600);
    assert.equal(steppedDown.attempts[0].baud, 1288000);
    assert.equal(steppedDown.attempts[0].ok, false);
    assert.equal(steppedDown.attempts[1].baud, 921600);
    assert.equal(steppedDown.attempts[1].ok, true);
    assert.equal(drv.currentBaudRate, 921600);

    // 3. Port 7 GPIO automation rules (P71 = J1-4 MISO, P72 = J1-3 SCK) + Port 3 backward compatibility
    const rP71 = await triggerGpioRule(drv, { pin: 'P71', action: 'high' });
    assert.equal(rP71.port, 'p7');
    assert.equal(rP71.p7 & (1 << 1), 2);
    const rP72 = await triggerGpioRule(drv, { pin: 'P72', action: 'toggle' });
    assert.equal(rP72.p7 & (1 << 2), 4);
    const rLegacyP3 = await triggerGpioRule(drv, { pinBit: 3, action: 'high' });
    assert.equal(rLegacyP3.port, 'p3');
    assert.equal(Boolean(rLegacyP3.p3 & (1 << 3)), true);
    await drv.disconnect();

    // 4. Browser reload while board is still powered at 1,288,000 bps -> connect(115200) auto-recovers at 1,288,000 bps!
    const tHot = new MockPN532Transport(new MockNTAG215());
    tHot.pn532BaudRate = 1288000;
    const baseWrite = tHot.write.bind(tHot);
    tHot.write = async (bytes) => {
      if (tHot.baudRate !== tHot.pn532BaudRate) return; // Ignore mismatched baud frames just like real UART silicon
      return baseWrite(bytes);
    };
    const drvReload = new PN532Driver();
    const fw = await drvReload.connect(tHot, { baudrate: 115200, usbInfo: { vid: 0x1a86, pid: 0x55d3 } });
    assert.equal(fw.ic, 0x32);
    assert.equal(drvReload.currentBaudRate, 1288000);
    await drvReload.disconnect();

    // 5. Attaching a NULLLAB device with autoTurbo: true (UI connect() default) auto-negotiates 1,288,000 bps and syncs dropdown options
    const fs = await import('node:fs');
    const { BAUD_RATE_CODES } = await import('../js/constants.js');
    const tAttach = new MockPN532Transport(new MockNTAG215());
    const drvAttach = new PN532Driver();
    await drvAttach.connect(tAttach, { baudrate: 115200, autoTurbo: true, usbInfo: { vid: 0x1a86, pid: 0x55d3 } });
    assert.equal(drvAttach.boardProfile.isNulllab, true);
    assert.equal(drvAttach.currentBaudRate, 1288000);
    assert.ok(drvAttach.lastTurboResult);
    assert.equal(drvAttach.lastTurboResult.baud, 1288000);
    await drvAttach.disconnect();
    assert.equal(drvAttach.currentBaudRate, 115200);
    assert.equal(drvAttach.lastTurboResult, null);

    // Non-NULLLAB boards keep 115,200 bps on default connect even when autoTurbo: true is passed
    const tGeneric = new MockPN532Transport(new MockNTAG215());
    const drvGeneric = new PN532Driver();
    await drvGeneric.connect(tGeneric, { baudrate: 115200, autoTurbo: true, usbInfo: { vid: 0x10c4, pid: 0xea60 } });
    assert.equal(drvGeneric.boardProfile.isNulllab, false);
    assert.equal(drvGeneric.currentBaudRate, 115200);
    assert.equal(drvGeneric.lastTurboResult, null);
    await drvGeneric.disconnect();

    // Verify both HTML baud dropdowns (<select x-model.number="baudrate"> and <select x-model.number="hsBaud">) contain all 9 PN532 baud values
    const htmlSrc = fs.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const topSelect = htmlSrc.match(/<select[^>]*x-model\.number="baudrate"[\s\S]*?<\/select>/);
    const hwSelect = htmlSrc.match(/<select[^>]*x-model\.number="hsBaud"[\s\S]*?<\/select>/);
    assert.ok(topSelect && hwSelect, 'Both top baudrate and Hardware hsBaud dropdowns must exist');
    for (const baudKey of Object.keys(BAUD_RATE_CODES)) {
      assert.ok(topSelect[0].includes(`value="${baudKey}"`), `Top baudrate dropdown missing option ${baudKey}`);
      assert.ok(hwSelect[0].includes(`value="${baudKey}"`), `Hardware hsBaud dropdown missing option ${baudKey}`);
    }
  });
});
describe('Suite 45: 100% Lossless JSON Save/Load, Underlying Raw Wire Preservation & External Format Fidelity', () => {
  function assertFirstPassCanonicalLossless(tag, label) {
    const json1 = exportTagJson(tag);
    const reloaded1 = importTagJson(json1);
    const json2 = exportTagJson(reloaded1);
    const reloaded2 = importTagJson(json2);
    assert.deepStrictEqual(reloaded1, tag, `${label}: 1st JSON round-trip altered or dropped fields`);
    assert.equal(json1, json2, `${label}: exportTagJson was not byte-for-byte idempotent`);
    assert.deepStrictEqual(reloaded2, reloaded1, `${label}: 2nd JSON round-trip altered fields`);
    return reloaded1;
  }

  it('guarantees 1st-pass deepStrictEqual JSON invariance across all 20 tag families including b_prime SFI records, Thru targets, SNEP, Trace & DFC', async () => {
    const { MockThruTarget, buildKovioBarcodeBinary } = await import('../js/thru_drivers.js');
    const { buildLlcpSnepPutFrame, parseLlcpSnepCapture } = await import('../js/p2p_link.js');
    const { importProxmarkTrace, importDesfireDfc, buildSnepTagObject } = await import('../js/tags.js');

    // 1. All 7 live InCommunicateThru protocols (specifically guarding b_prime Calypso SFI 07/08/09 records!)
    for (const mode of ['st25tb', 'sr176', 'cts512b', 'picopass', 'cryptorf', 'b_prime', 'kovio']) {
      const mock = new MockThruTarget(mode);
      const mgr = new TagManager(mock.createMockDriver());
      const readMode = mode === 'cts512b' ? 'cts' : mode;
      const liveThruTag = await mgr.readThruTag(readMode);
      const reloaded = assertFirstPassCanonicalLossless(liveThruTag, `Live Thru ${mode}`);
      if (mode === 'b_prime') {
        assert.equal(reloaded.family, 'b_prime');
        assert.ok(reloaded.b_prime.records.length >= 2, 'b_prime SFI records must never be wiped on JSON reload');
        assert.equal(reloaded.b_prime.records[0], liveThruTag.innovatron_b_prime.environment_hex);
        assert.equal(reloaded.b_prime.records[1], liveThruTag.innovatron_b_prime.event1_hex);
      }
      if (mode === 'kovio') {
        assert.equal(exportRawBinary(reloaded).length, 16);
      }
    }

    // Minimal b_prime JSON without b_prime.records derives records from innovatron_b_prime SFI hex fields
    const minimalBPrime = importTagJson({
      protocol: 'ISO14443-B',
      chip: "Innovatron ISO 14443-B' Calypso",
      uid: '1F A2 B3 C4',
      innovatron_b_prime: {
        apgen_cmd: '01 0F FF FF 00 10',
        atr_hex: '0F 45 02 1F A2 B3 C4',
        environment_hex: '24 10 02 50',
        event1_hex: '16 01 20 26',
      },
    });
    assert.equal(minimalBPrime.family, 'b_prime');
    assert.deepStrictEqual(minimalBPrime.b_prime.records, ['24 10 02 50', '16 01 20 26']);
    assertFirstPassCanonicalLossless(minimalBPrime, 'Derived B-Prime SFI records');

    // 2. NFCIP-1 LLCP 1.1 + SNEP v1.0 Beam tag + byte-exact wire export
    const snepWire = buildLlcpSnepPutFrame(encodeRecords([{ kind: 'uri', prefix: 'https://', uri: 'field532.dev/snep' }]));
    const snepTag = buildSnepTagObject(parseLlcpSnepCapture(snepWire), { baud: '424 kbps', fragments: 2 });
    const snepReloaded = assertFirstPassCanonicalLossless(snepTag, 'LLCP/SNEP Beam');
    assert.deepStrictEqual(exportRawBinary(snepReloaded), snepWire);

    // 3. Proxmark3 .trace RF wire capture + byte-exact .trace export
    const traceBytes = new Uint8Array([
      0x10, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00, 0x26, 0x00,
      0x50, 0x00, 0x00, 0x00, 0x10, 0x00, 0x02, 0x80, 0x44, 0x00, 0x00,
    ]);
    const traceTag = importProxmarkTrace(traceBytes, 'reqa.trace');
    const traceReloaded = assertFirstPassCanonicalLossless(traceTag, 'Proxmark3 RF Trace');
    assert.deepStrictEqual(exportRawBinary(traceReloaded), traceBytes);

    // 4. DESFire .dfc Credential
    const dfcText = [
      'Filetype: DFC Credential',
      'Version: 1',
      'Card Generation: EV2',
      'Card Storage: 4096',
      'UID: 04 11 22 33 44 55 66',
      'PICC Key Settings 1: 0F',
      'PICC Key Settings 2: 81',
      'PICC Authentication Mode: AES',
      'Application 0 AID: 53 49 4F',
      'Application 0 Key 0: 00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF',
      'Application 0 Key 0 Version: 01',
      'Application 0 File 0 Number: 0F',
      'Application 0 File 0 Type: Standard Data',
      'Application 0 File 0 Communication Settings: 00',
      'Application 0 File 0 Access Rights: E0 E0',
      'Application 0 File 0 Size: 4',
      'Application 0 File 0 Data: 30 02 01 01',
      'Application 0 File 0 Data Complete: 1',
    ].join('\n');
    const dfcTag = importDesfireDfc(dfcText, 'sio.dfc');
    assertFirstPassCanonicalLossless(dfcTag, 'DESFire DFC Credential');

    // 5. ISO14443-3A, ISO14443-3B, Type 5 SLIX (with 32B Signature, DSFID/AFI & Passwords), Kovio 256b, Unknown
    const slixNfc = [
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: SLIX',
      'UID: E0 04 01 08 49 D0 DC 81',
      'DSFID: 01',
      'AFI: 3D',
      'IC Reference: 01',
      'Lock DSFID: true',
      'Lock AFI: false',
      'Block Count: 4',
      'Block Size: 04',
      'Data Content: E1 40 04 00 03 08 D1 01 04 54 02 65 6E 4F FE 00',
      'Security Status: 00 00 00 01',
      'Capabilities: Default',
      'Password Read: 11 22 33 44',
      'Password Privacy: 0F 0F 0F 0F',
      'Signature: A6 25 54 03 74 24 C4 38 36 F4 89 70 76 1A 72 27 54 D9 E7 3D 38 CB 4C 1B 3E FD 0E DF 8A F6 7E 3D',
      'Privacy Mode: false',
      'Protection Pointer: 32',
      'Protection Condition: 02',
      'Lock EAS: true',
      'Lock PPL: true',
    ].join('\n');
    const slixTag = importFlipperNfc(slixNfc);
    assert.equal(slixTag.family, 'type5');
    assert.equal(slixTag.signature.startsWith('A6 25 54 03'), true);
    assert.equal(slixTag.iso15693.dsfid, '01');
    assert.equal(slixTag.iso15693.afi, '3D');
    assert.equal(slixTag.iso15693.passwords.read, '11 22 33 44');
    const slixReloaded = assertFirstPassCanonicalLossless(slixTag, 'Type 5 SLIX with Signature & Passwords');
    assert.equal(exportRawBinary(slixReloaded).length, 16);
    assert.equal(canExportFlipperNfc(slixReloaded), true);
    const slixReimported = importFlipperNfc(exportFlipperNfc(slixReloaded));
    assert.equal(slixReimported.signature, slixTag.signature);
    assert.equal(slixReimported.iso15693.passwords.privacy, '0F 0F 0F 0F');
    assert.equal(slixReimported.iso15693.lock_eas, true);

    const kovio256 = importRawBinary(buildKovioBarcodeBinary({ url: 'https://field532.dev/256', bitSize: 256 }), 'kovio256.bin');
    assert.equal(kovio256.family, 'kovio');
    assert.deepStrictEqual(exportRawBinary(assertFirstPassCanonicalLossless(kovio256, 'Kovio 256b')), exportRawBinary(kovio256));

    const iso3a = importFlipperNfc('Filetype: Flipper NFC device\nVersion: 4\nDevice type: ISO14443-3A\nUID: 04 11 22 33\nATQA: 00 04\nSAK: 00\n');
    const iso3b = importFlipperNfc('Filetype: Flipper NFC device\nVersion: 4\nDevice type: ISO14443-3B\nUID: 11 22 33 44\nApplication data: 00 00 00 00\nProtocol info: 71 81 80\n');
    assertFirstPassCanonicalLossless(iso3a, 'ISO14443-3A');
    assertFirstPassCanonicalLossless(iso3b, 'ISO14443-3B');
  });

  it('preserves byte-exact raw binary remainders & signatures (88B/122B/288B/352B/572B/2080B/unaligned), partial ?? masks, and Sealed Bundle Uint8Array hashes', async () => {
    const { generateKeypair, buildPublicKeyCardRecord, packHiddenF532Crypto } = await import('../js/keypair_lab.js');
    const { buildSealedEvidenceBundle, verifySealedEvidenceBundle } = await import('../js/forensics_lab.js');
    const { encodeOpenSpoolNdefRecord } = await import('../js/filament_tags.js');

    // 1. Byte-exact binary round-trip across appended-signature & trailing-byte dumps (including non-7B UID 572B dump!)
    const makeAppendedDump = (totalLen, sigOffset, firstByte = 0x04) => {
      const b = new Uint8Array(totalLen);
      for (let i = 0; i < totalLen; i++) b[i] = (i * 17 + 3) & 0xFF;
      b[0] = firstByte;
      if (totalLen === 88) { b[12] = 0xE1; b[13] = 0x10; b[14] = 0x05; b[15] = 0x00; }
      for (let i = sigOffset; i < totalLen; i++) b[i] = 0xA0 + ((i - sigOffset) & 0x1F);
      return b;
    };
    for (const [label, rawBuf] of [
      ['88B UL-Nano + 32B sig', makeAppendedDump(88, 56, 0x04)],
      ['288B NTAG223 + 48B sig', makeAppendedDump(288, 240, 0x04)],
      ['352B NTAG224 + 48B sig', makeAppendedDump(352, 304, 0x04)],
      ['572B NTAG215 + 32B sig (7B UID)', makeAppendedDump(572, 540, 0x04)],
      ['572B Type2 + 32B sig (non-7B UID header)', (() => { const b = makeAppendedDump(572, 540, 0x08); b[9] = 0x00; return b; })()],
      ['2080B NTAG I2C 2K + 32B sig', makeAppendedDump(2080, 2048, 0x04)],
      ['122B Topaz 96 + 2B trailer', (() => {
        const b = new Uint8Array(122);
        b.set(parseHex('11 0C 04 11 22 33 00 00 00 00 E1 10 0E 00 03 00 FE'), 0);
        b[120] = 0xDE; b[121] = 0xAD;
        return b;
      })()],
      ['3B unaligned binary', new Uint8Array([0xCA, 0xFE, 0xBA])],
      ['15B unaligned binary', new Uint8Array(15).map((_, i) => i + 1)],
      ['533B partial Type 2 binary', new Uint8Array(533).map((_, i) => (i * 7) & 0xFF)],
    ]) {
      const imported = importRawBinary(rawBuf, 'sample.bin');
      const reloaded = assertFirstPassCanonicalLossless(imported, label);
      if (rawBuf.length >= 88 && [88, 288, 352, 572, 2080].includes(rawBuf.length)) {
        assert.ok(reloaded.signature.length > 0, `${label}: signature must never be dropped`);
      }
      const exported = exportRawBinary(reloaded);
      assert.deepStrictEqual(exported, rawBuf, `${label}: exportRawBinary must reproduce exact input bytes`);
    }

    // 2. .ndef OpenSpool filament import attaches filament_tag immediately (before JSON round-trip)
    const osBytes = encodeRecords([encodeOpenSpoolNdefRecord({ brand: 'Prusament', material: 'PETG', color_hex: '#FF6600', min_temp_c: 230, max_temp_c: 250 })]);
    const osNdefTag = importRawBinary(osBytes, 'spool.ndef');
    assert.ok(osNdefTag.filament_tag, 'importRawBinary(.ndef) must populate filament_tag immediately');
    assert.equal(osNdefTag.filament_tag.format, 'openspool');
    assertFirstPassCanonicalLossless(osNdefTag, 'OpenSpool .ndef');

    // 3. Partial ?? unknown byte masks in Flipper .nfc & .mct survive Tag -> JSON -> Tag -> Flipper intact
    const partialFlp = [
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: Mifare Classic',
      'UID: 11 22 33 44',
      'ATQA: 00 04',
      'SAK: 08',
      'Mifare Classic type: 1K',
      'Data format version: 2',
      'Block 0: 11 22 33 44 00 08 04 00 62 63 64 65 66 67 68 69',
      'Block 1: AA BB ?? ?? EE FF 00 11 22 33 44 55 66 77 88 99',
      'Block 2: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00',
      'Block 3: ?? ?? ?? ?? ?? ?? FF 07 80 69 A0 A1 A2 A3 A4 A5',
    ].join('\n');
    const pTag = importFlipperNfc(partialFlp);
    assert.equal(pTag.sectors[0].blocks[1].masked_hex, 'AA BB ?? ?? EE FF 00 11 22 33 44 55 66 77 88 99');
    assert.equal(pTag.sectors[0].blocks[3].masked_hex, '?? ?? ?? ?? ?? ?? FF 07 80 69 A0 A1 A2 A3 A4 A5');
    const pReloaded = assertFirstPassCanonicalLossless(pTag, 'Flipper Partial ?? MIFARE');
    const pOutLines = exportFlipperNfc(pReloaded).split('\n');
    assert.equal(pOutLines.find((l) => l.startsWith('Block 1:')), 'Block 1: AA BB ?? ?? EE FF 00 11 22 33 44 55 66 77 88 99');
    assert.equal(pOutLines.find((l) => l.startsWith('Block 3:')), 'Block 3: ?? ?? ?? ?? ?? ?? FF 07 80 69 A0 A1 A2 A3 A4 A5');

    const partialMct = [
      '+Sector: 0',
      '11223344000804006263646566676869',
      'AABB----EEFF00112233445566778899',
      '00000000000000000000000000000000',
      '------------FF078069D3F7D3F7D3F7',
    ].join('\n');
    const mctTag = importMctOrEml(partialMct, 'partial.mct');
    assert.equal(mctTag.sectors[0].blocks[1].masked_hex, 'AA BB ?? ?? EE FF 00 11 22 33 44 55 66 77 88 99');
    assert.equal(mctTag.sectors[0].blocks[3].masked_hex, '?? ?? ?? ?? ?? ?? FF 07 80 69 D3 F7 D3 F7 D3 F7');
    assertFirstPassCanonicalLossless(mctTag, 'MCT Partial - Mask');

    // 4. Sealed Forensic Evidence Bundle with Uint8Array f532_crypto records + Multi-card fleet preservation
    const kp = await generateKeypair('ed25519', 'SealTest');
    const pubRec = buildPublicKeyCardRecord(kp);
    const hidden = packHiddenF532Crypto(pubRec);
    const t2Buf = new Uint8Array(540);
    t2Buf.set(parseHex('04 A1 B2 9F C3 D4 E5 F6 5A 48 00 00 E1 10 3E 00'), 0);
    t2Buf.set(concatBytes(wrapNdefTlv(encodeRecords([pubRec])), hidden), 16);
    const cryptoTag = importRawBinary(t2Buf, 'crypto.bin');

    const sealed = buildSealedEvidenceBundle({
      caseId: 'CASE-LOSSLESS-45',
      analyst: 'Verifier',
      notes: 'Multi-card Uint8Array seal check',
      fleetTags: [
        { label: 'Card A (Crypto)', addedUtc: '2026-12-12T00:00:00.000Z', tag: cryptoTag },
        { label: 'Card B (Spool)', addedUtc: '2026-12-12T00:01:00.000Z', tag: osNdefTag },
      ],
    });
    const plainJsonBundle = JSON.stringify(sealed, null, 2);
    assert.equal(plainJsonBundle.includes('"0":'), false, 'Sealed bundle must serialize Uint8Arrays as hex, never numeric-key objects');
    assert.equal(verifySealedEvidenceBundle(sealed).valid, true);
    assert.equal(verifySealedEvidenceBundle(plainJsonBundle).valid, true);

    const bundleImported = importTagJson(plainJsonBundle);
    assert.equal(bundleImported.evidence_bundle_meta.total_fleet_tags, 2);
    assert.equal(bundleImported.evidence_bundle_meta.notes, 'Multi-card Uint8Array seal check');
    assert.equal(bundleImported.evidence_bundle_fleet.length, 2);
    assert.ok(bundleImported.records[0].f532_crypto.data instanceof Uint8Array);
    assert.ok(bundleImported.evidence_bundle_fleet[0].tag.records[0].f532_crypto.data instanceof Uint8Array);
    assert.equal(bundleImported.evidence_bundle_fleet[1].tag.filament_tag.format, 'openspool');
    assertFirstPassCanonicalLossless(bundleImported, 'Multi-card Sealed Evidence Bundle Tag');
  });

  it('captures 100% of underlying live Type 4 CC/Proprietary files, >96B DESFire files/records, Smartcard raw FCI/CBOR/DER, and PM3/Metrodroid fields', async () => {
    // 1. Proxmark3 mfu (Counters/Tearing + Card), iclass (Kd/Kc backfill), mfdes (PICC 000000 + keys), and Metrodroid CEPAS + multi-card FareBot
    const pm3Mfu = importTagJson({
      Created: 'proxmark3',
      FileType: 'mfu',
      Card: {
        UID: '04112233445566',
        Version: '0004040201001103',
        TBO_0: '0000',
        TBO_1: '00',
        Counter0: 42,
        Tearing0: 'BD',
        Counter1: 7,
        Tearing1: '00',
      },
      blocks: Object.fromEntries(Array.from({ length: 135 }, (_, i) => [String(i), i === 3 ? 'E1103E00' : '00000000'])),
    });
    assert.equal(pm3Mfu.counter, 42);
    assert.equal(pm3Mfu.ev1_counters.length, 2);
    assert.equal(pm3Mfu.ev1_counters[0].validFlag, true);
    assert.equal(pm3Mfu.proxmark3_card.TBO_0, '0000');
    assertFirstPassCanonicalLossless(pm3Mfu, 'Proxmark3 mfu JSON');

    const pm3Iclass = importTagJson({
      Created: 'proxmark3',
      FileType: 'iclass',
      Card: {
        CSN: '6DC25B15FEFF12E0',
        Configuration: '12FFFFFF7F1FFF3C',
        Epurse: 'FFFFFFFF05FEFFFF',
        Kd: 'B2453554FC7F4148',
        Kc: 'A1A2A3A4A5A6A7A8',
        AIA: 'FFFFFF000CFFFFFF',
      },
      blocks: {
        0: 'FFFFFFFFFFFFFFFF',
        3: 'FFFFFFFFFFFFFFFF',
        6: '030303030003E017',
      },
    });
    assert.equal(pm3Iclass.pages[0].hex, '6D C2 5B 15 FE FF 12 E0');
    assert.equal(pm3Iclass.pages[3].hex, 'B2 45 35 54 FC 7F 41 48');
    assert.equal(pm3Iclass.picopass.kd_hex, 'B2 45 35 54 FC 7F 41 48');
    assert.equal(pm3Iclass.picopass.kc_hex, 'A1 A2 A3 A4 A5 A6 A7 A8');
    assertFirstPassCanonicalLossless(pm3Iclass, 'Proxmark3 iclass JSON');

    const mdCepas = importTagJson({
      tagId: 'a1b2c3d4',
      scannedAt: { timeInMillis: 1700000000000, tz: 'Asia/Singapore' },
      iso7816: { applications: [{ type: 'cepas' }] },
      cepasCompat: { purses: [{ id: 3, can: '1123456789123456', purseBalance: 1550 }] },
    });
    assert.equal(mdCepas.scanned_tz, 'Asia/Singapore');
    assert.ok(mdCepas.metrodroid_iso7816, 'metrodroid_iso7816 preserved');
    assert.ok(mdCepas.metrodroid_cepas, 'metrodroid_cepas preserved separately');
    assert.equal(mdCepas.security_card.cepas.balanceSgd, 'SGD 15.50');
    assertFirstPassCanonicalLossless(mdCepas, 'Metrodroid Dual ISO7816 + CEPAS');

    const farebotMulti = importTagJson({
      cards: [
        { tagId: '04010203040506', applications: { '3229011': { files: { '0': { data: 'AABBCCDD' } } } } },
        { tagId: '04090807060504', applications: { '1118481': { files: { '1': { data: '11223344' } } } } },
      ],
    });
    assert.equal(farebotMulti.multi_card_fleet.length, 2);
    assert.equal(farebotMulti.multi_card_fleet[1].uid_compact, '04090807060504');
    assertFirstPassCanonicalLossless(farebotMulti, 'FareBot Multi-Card Export');

    // 2. Live Type 4 read with extended 23B CC containing a 0x05 Proprietary File Control TLV (E105) + >96B DESFire Standard file
    const propData = new Uint8Array(24).map((_, i) => 0x50 + i);
    const bigDfFile = new Uint8Array(140).map((_, i) => (i + 1) & 0xFF);
    const ndefPayload = encodeRecords([{ kind: 'text', lang: 'en', text: 'Type4Raw' }]);
    const nlenPrefix = new Uint8Array([(ndefPayload.length >> 8) & 0xFF, ndefPayload.length & 0xFF]);
    const rawE104 = concatBytes(nlenPrefix, ndefPayload);
    // 23-byte CC: 15B NDEF File Control TLV (04 06 E104 0100 00 00) + 8B Proprietary File Control TLV (05 06 E105 0018 00 00)
    const cc23 = parseHex('00 17 20 00 3B 00 34 04 06 E1 04 01 00 00 00 05 06 E1 05 00 18 00 00');
    let selectedEf = '';
    let dfFrameStep = 0;
    const ver28 = parseHex('04 01 01 12 00 18 05 04 01 01 02 00 18 05 04 11 22 33 44 55 66 AA BB CC DD EE 12 24');

    const t4Transport = new MockPN532Transport(new MockNTAG215());
    const origW = t4Transport.write.bind(t4Transport);
    t4Transport.write = async (bytes) => {
      const cmd = bytes[6];
      if (cmd === 0x4A) {
        if (bytes[8] !== 0x00) {
          t4Transport._enqueue(cmd, new Uint8Array([0x00]));
          return;
        }
        // Return ISO 14443-4A target (SAK 0x20, ATS 05 78 80 71 02)
        t4Transport._enqueue(cmd, parseHex('01 01 03 44 20 04 04 11 22 33 05 78 80 71 02'));
        return;
      }
      if (cmd === 0x40) {
        const apdu = bytes.slice(8, -2);
        const reply = (body) => t4Transport._enqueue(cmd, concatBytes(new Uint8Array([0x00]), body));
        const hex = fmtHexCompact(apdu);
        if (hex === '00A4040007D276000085010100') { reply(parseHex('9000')); return; }
        if (hex === '00A4000C02E103') { selectedEf = 'E103'; reply(parseHex('9000')); return; }
        if (hex === '00A4000C02E104') { selectedEf = 'E104'; reply(parseHex('9000')); return; }
        if (hex === '00A4000C02E105') { selectedEf = 'E105'; reply(parseHex('9000')); return; }
        if (apdu[0] === 0x00 && apdu[1] === 0xB0) {
          const off = (apdu[2] << 8) | apdu[3];
          const le = apdu[4];
          const src = selectedEf === 'E103' ? cc23 : (selectedEf === 'E104' ? rawE104 : propData);
          reply(concatBytes(src.slice(off, off + le), parseHex('9000')));
          return;
        }
        // DESFire native/wrapped commands
        const ins = apdu[0] === 0x90 ? apdu[1] : apdu[0];
        const data = apdu[0] === 0x90 ? (apdu.length > 5 ? apdu.slice(5, 5 + apdu[4]) : new Uint8Array(0)) : apdu.slice(1);
        if (ins === 0x60) { dfFrameStep = 1; reply(concatBytes(ver28.slice(0, 7), parseHex('91AF'))); return; }
        if (ins === 0xAF && dfFrameStep === 1) { dfFrameStep = 2; reply(concatBytes(ver28.slice(7, 14), parseHex('91AF'))); return; }
        if (ins === 0xAF && dfFrameStep === 2) { dfFrameStep = 0; reply(concatBytes(ver28.slice(14, 28), parseHex('9100'))); return; }
        if (ins === 0x6E) { reply(parseHex('00 0F 00 91 00')); return; }
        if (ins === 0x5A) { reply(parseHex('9100')); return; }
        if (ins === 0x45) { reply(parseHex('0F 81 91 00')); return; }
        if (ins === 0x64) { reply(parseHex('01 91 00')); return; }
        if (ins === 0x6A) { reply(parseHex('11 22 33 91 00')); return; }
        if (ins === 0x6F) { reply(parseHex('01 91 00')); return; }
        if (ins === 0xF5) {
          // Standard Data file (0x00), Plain (0x00), Free Read E0 E0, size 140 (0x00008C LE = 8C 00 00)
          reply(parseHex('00 00 E0 E0 8C 00 00 91 00'));
          return;
        }
        if (ins === 0xBD) {
          const fOff = data[1] | (data[2] << 8) | (data[3] << 16);
          const fLen = data[4] | (data[5] << 8) | (data[6] << 16);
          reply(concatBytes(bigDfFile.slice(fOff, fOff + fLen), parseHex('9100')));
          return;
        }
        reply(parseHex('6A82'));
        return;
      }
      return origW(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t4Transport);
    const liveT4Df = await new TagManager(drv).readTag();
    await drv.disconnect();

    assert.ok(liveT4Df.type4, 'live Type 4 read must populate tag.type4');
    assert.equal(liveT4Df.type4.raw_ndef_file_hex, fmtHex(rawE104));
    assert.equal(liveT4Df.type4.proprietary_files.length, 1);
    assert.equal(liveT4Df.type4.proprietary_files[0].file_id, 'E105');
    assert.equal(liveT4Df.type4.proprietary_files[0].data_hex, fmtHex(propData));
    assert.deepStrictEqual(liveT4Df.desfire.aids, ['112233']);
    assert.equal(liveT4Df.desfire.applications[0].files[0].data_hex, fmtHex(bigDfFile), 'Full 140B plain DESFire file must be captured without 96B truncation');
    assertFirstPassCanonicalLossless(liveT4Df, 'Live Type 4 + Full 140B DESFire File');
  });
});

describe('Suite 46: Low-Latency Tag Detection, Retry Preservation, Fast Smartcard/MIFARE Read & Atomic Bridge Streaming', () => {
  it('tracks MxRtyPassiveActivation across operations, restores background Auto-Scan retries without clobbering, and suppresses empty-poll log churn', async () => {
    const retryFrames = [];
    const t = new MockPN532Transport(new MockNTAG215());
    const origWrite = t.write.bind(t);
    let cardPresent = false;
    t.write = async (bytes) => {
      const cmd = bytes[6];
      if (cmd === 0x32 && bytes[7] === 0x05) {
        retryFrames.push(bytes[10]);
      }
      if (cmd === 0x4A && !cardPresent) {
        t._enqueue(0x4A, new Uint8Array([0x00]));
        return;
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    assert.equal(drv.passiveActivationRetries, 0x20);
    retryFrames.length = 0;

    // 1. Simulate Auto-Scan setting MxRtyPassiveActivation = 0x01; repeated ensurePassiveRetries(0x01) must be 0-byte no-ops
    const changed1 = await drv.ensurePassiveRetries(0x01, { quiet: true });
    const changed2 = await drv.ensurePassiveRetries(0x01, { quiet: true });
    assert.equal(changed1, true);
    assert.equal(changed2, false);
    assert.deepEqual(retryFrames, [0x01]);
    assert.equal(drv.passiveActivationRetries, 0x01);

    // 2. Empty quiet polls must produce zero new InteractionLog entries, while real target hits still log
    const logCountBefore = drv.log.entries.length;
    const emptyRes = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 150, { quietEmpty: true, quietTimeout: true });
    assert.equal(emptyRes.length, 0);
    assert.equal(drv.log.entries.length, logCountBefore, 'Empty quiet Auto-Scan polls must not spam InteractionLog');

    cardPresent = true;
    const hitRes = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 150, { quietEmpty: true, quietTimeout: true });
    assert.equal(hitRes.length, 1);
    assert.equal(drv.log.entries.length, logCountBefore + 1, 'Actual target detections must still be recorded in InteractionLog');

    // 3. Intervening pollForTarget(maxTg=2) must restore 0x01 (not clobber back to 0x20!)
    const mgr = new TagManager(drv);
    retryFrames.length = 0;
    const polled = await mgr.pollForTarget(300, { multiProtocol: true, maxTg: 2 });
    assert.equal(polled.length, 1);
    assert.equal(drv.passiveActivationRetries, 0x01, 'pollForTarget must restore prior Auto-Scan 0x01 retry count');
    assert.equal(retryFrames[0], 0x03);
    assert.equal(retryFrames[retryFrames.length - 1], 0x01);

    await drv.disconnect();
  });

  it('fires onDetected before memory-read APDUs and short-circuits 17 redundant EMV/smartcard probes on confirmed DESFire & Type 4 cards', async () => {
    const ndefPayload = encodeRecords([{ kind: 'uri', prefix: 'https://', uri: 'field532.local/fast' }]);
    const rawE104 = concatBytes(new Uint8Array([0x00, ndefPayload.length]), ndefPayload);
    const cc15 = parseHex('00 0F 20 00 3B 00 34 04 06 E1 04 01 00 00 00');
    const ver28 = parseHex('04 01 01 12 00 18 05 04 01 01 02 00 18 05 04 11 22 33 44 55 66 AA BB CC DD EE 12 24');
    let selectedEf = '';
    let dfStep = 0;
    const apduLog = [];
    const events = [];

    const t = new MockPN532Transport(new MockNTAG215());
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      const cmd = bytes[6];
      if (cmd === 0x4A) {
        t._enqueue(cmd, parseHex('01 01 03 44 20 07 04 AA BB CC DD 11 22 05 78 80 71 02'));
        return;
      }
      if (cmd === 0x40) {
        const apdu = bytes.slice(8, -2);
        const hex = fmtHexCompact(apdu);
        apduLog.push(hex);
        events.push(`apdu:${hex}`);
        const reply = (body) => t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), body));
        if (hex === '00A4040007D276000085010100') { reply(parseHex('9000')); return; }
        if (hex === '00A4000C02E103') { selectedEf = 'E103'; reply(parseHex('9000')); return; }
        if (hex === '00A4000C02E104') { selectedEf = 'E104'; reply(parseHex('9000')); return; }
        if (apdu[0] === 0x00 && apdu[1] === 0xB0) {
          const off = (apdu[2] << 8) | apdu[3];
          const le = apdu[4];
          const src = selectedEf === 'E103' ? cc15 : rawE104;
          reply(concatBytes(src.slice(off, off + le), parseHex('9000')));
          return;
        }
        const ins = apdu[0] === 0x90 ? apdu[1] : apdu[0];
        if (ins === 0x60) { dfStep = 1; reply(concatBytes(ver28.slice(0, 7), parseHex('91AF'))); return; }
        if (ins === 0xAF && dfStep === 1) { dfStep = 2; reply(concatBytes(ver28.slice(7, 14), parseHex('91AF'))); return; }
        if (ins === 0xAF && dfStep === 2) { dfStep = 0; reply(concatBytes(ver28.slice(14, 28), parseHex('9100'))); return; }
        if (ins === 0x6E) { reply(parseHex('00 10 00 91 00')); return; }
        if (ins === 0x45) { reply(parseHex('0F 01 91 00')); return; }
        if (ins === 0x6A) { reply(parseHex('9100')); return; }
        reply(parseHex('6A82'));
        return;
      }
      return origW(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const mgr = new TagManager(drv);
    let detectedMeta = null;
    const tag = await mgr.readTag({
      onDetected: (det) => {
        detectedMeta = det;
        events.push(`detected:${det.uid_compact}`);
      },
    });
    await drv.disconnect();

    assert.ok(detectedMeta, 'onDetected callback must fire as soon as InListPassiveTarget isolates the target');
    assert.equal(detectedMeta.uid_compact, '04AABBCCDD1122');
    assert.ok(detectedMeta.family_hint.includes('ISO 14443-4'));
    assert.equal(events[0], 'detected:04AABBCCDD1122', 'onDetected must fire before the very first memory-read APDU');
    assert.ok(tag.desfire, 'DESFire inspection succeeded');
    // Confirm zero EMV PPSE (32504159...) or FIDO2 (A0000006472F0001) or raw 0x70 MIFARE Plus probes were wasted
    assert.equal(apduLog.some((h) => h.includes('325041592E535953')), false, 'Must skip EMV PPSE probe after DESFire match');
    assert.equal(apduLog.some((h) => h.includes('A0000006472F0001')), false, 'Must skip FIDO2/smartcard sweep after DESFire match');
    assert.equal(apduLog.some((h) => h.startsWith('70')), false, 'Must skip raw 0x70 MIFARE Plus probe after DESFire match');
  });

  it('unlocks MAD/NDEF MIFARE Classic sectors Key-A-first, aborts immediately on card removal, and restores background retries', async () => {
    let cardOnCoil = true;
    const authAttempts = [];
    const t = new MockPN532Transport(new MockNTAG215());
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      const cmd = bytes[6];
      if (cmd === 0x4A) {
        if (!cardOnCoil) {
          t._enqueue(cmd, new Uint8Array([0x00]));
          return;
        }
        t._enqueue(cmd, parseHex('01 01 00 04 08 04 DE AD BE EF'));
        return;
      }
      if (cmd === 0x40) {
        const sub = bytes[8];
        if (sub === 0x60 || sub === 0x61) {
          const blk = bytes[9];
          const keyHex = fmtHexCompact(bytes.slice(10, 16));
          authAttempts.push({ blk, type: sub === 0x60 ? 'A' : 'B', keyHex });
          // Sector 0 uses MAD Key A (A0A1A2A3A4A5); simulate user lifting the card when Sector 1 starts!
          if (blk === 0 && sub === 0x60 && keyHex === 'A0A1A2A3A4A5') {
            t._enqueue(cmd, new Uint8Array([0x00]));
            return;
          }
          if (blk >= 4) {
            cardOnCoil = false;
          }
          t._enqueue(cmd, new Uint8Array([0x14]));
          return;
        }
        if (sub === 0x30) {
          const blk = bytes[9];
          const blockData = new Uint8Array(16);
          if (blk === 0) blockData.set(parseHex('DE AD BE EF 2C 08 04 00 01 02 03 04 05 06 07 08'));
          if (blk === 3) blockData.set(parseHex('A0 A1 A2 A3 A4 A5 78 77 88 C1 00 00 00 00 00 00'));
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), blockData));
          return;
        }
      }
      return origW(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    await drv.ensurePassiveRetries(0x01, { quiet: true });
    const mgr = new TagManager(drv);
    const progressEvents = [];
    const tag = await mgr.readTag({ onProgress: (p) => progressEvents.push(p) });
    assert.equal(drv.passiveActivationRetries, 0x01, '_readMifareClassic must restore background 0x01 retry count');
    await drv.disconnect();

    assert.equal(tag.sectors.length, 16);
    assert.ok(progressEvents.length >= 16, 'onProgress must report live sector-by-sector progress');
    assert.equal(tag.sectors[0].authed, true);
    assert.equal(tag.sectors[0].key_a, 'A0A1A2A3A4A5');
    assert.equal(authAttempts[0].blk, 0);
    assert.equal(authAttempts[0].type, 'A');
    assert.equal(authAttempts[0].keyHex, 'FFFFFFFFFFFF', 'Sector 0 tries factory FFFFFFFFFFFF Key A first for zero-fail blank cards');
    assert.equal(authAttempts[1].blk, 0);
    assert.equal(authAttempts[1].type, 'A');
    assert.equal(authAttempts[1].keyHex, 'A0A1A2A3A4A5', 'Sector 0 tries MAD Key A second without falling through to Key B');
    // Once cardOnCoil became false on Sector 1's first failed auth, _readMifareClassic must abort immediately!
    assert.equal(authAttempts.length, 3, 'Card removal mid-read must abort immediately after 1 failed Sector 1 auth instead of hammering Sectors 2..15');
  });

  it('piggybacks atomic flush onto PythonBridgeTransport /bridge/write and streams short PN532 frames in <15ms in pn532_bridge.py', async () => {
    const { PythonBridgeTransport } = await import('../js/transports.js');
    const cpNode = await import('node:child_process');

    // 1. Verify JS PythonBridgeTransport batches flushInput() + write() into a single POST /bridge/write
    const origFetch = globalThis.fetch;
    const calls = [];
    globalThis.fetch = async (url, init = {}) => {
      calls.push({ url, method: init.method || 'GET', body: init.body ? JSON.parse(init.body) : null });
      return { ok: true, async json() { return { ok: true }; } };
    };
    try {
      const bt = new PythonBridgeTransport('http://127.0.0.1:8765');
      bt.connected = true;
      bt._pushBytes(new Uint8Array([0xAA, 0xBB]));
      await bt.flushInput();
      assert.equal(bt._buf.length, 0);
      assert.equal(calls.length, 0, 'flushInput() must not issue a standalone blocking HTTP POST');
      await bt.write(new Uint8Array([0x00, 0x00, 0xFF, 0x02, 0xFE, 0xD4, 0x02, 0x2A, 0x00]));
      assert.equal(calls.length, 1);
      assert.equal(calls[0].url, 'http://127.0.0.1:8765/bridge/write');
      assert.equal(calls[0].body.flush, true);
      assert.equal(calls[0].body.hex, '0000FF02FED4022A00');
      // Subsequent write without flushInput() omits flush flag
      await bt.write(new Uint8Array([0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00]));
      assert.equal(calls.length, 2);
      assert.equal(calls[1].body.flush, undefined);
    } finally {
      globalThis.fetch = origFetch;
    }

    // 2. Verify pn532_bridge.py SerialBridge atomic flush+write and non-blocking read(1)+in_waiting loop
    const repoRoot = new URL('..', import.meta.url).pathname;
    const pyScript = [
      'import sys, types, threading, time',
      'sys.modules.setdefault("serial", types.ModuleType("serial"))',
      'sys.modules.setdefault("serial.tools", types.ModuleType("serial.tools"))',
      'sys.modules.setdefault("serial.tools.list_ports", types.ModuleType("serial.tools.list_ports"))',
      'import sys, types; m = types.ModuleType("serial"); m.EIGHTBITS = 8; m.PARITY_NONE = "N"; m.STOPBITS_ONE = 1; m.SerialException = Exception; tl = types.ModuleType("serial.tools.list_ports"); tl.comports = lambda: []; sys.modules["serial"] = m; sys.modules["serial.tools"] = types.ModuleType("serial.tools"); sys.modules["serial.tools.list_ports"] = tl; import pn532_bridge',
      'ACK = bytes.fromhex("0000ff00ff00")',
      'CMD = bytes.fromhex("d402")',
      'class FakeSer:',
      '    def __init__(self):',
      '        self.is_open = True',
      '        self.buf = bytearray(ACK)',
      '        self.events = []',
      '    @property',
      '    def in_waiting(self): return len(self.buf)',
      '    def reset_input_buffer(self): self.events.append("flush")',
      '    def write(self, d): self.events.append(("write", bytes(d)))',
      '    def flush(self): self.events.append("ser_flush")',
      '    def read(self, n=1):',
      '        if not self.buf:',
      '            time.sleep(0.015)',
      '            return b""',
      '        out = bytes(self.buf[:n])',
      '        del self.buf[:n]',
      '        return out',
      'b = pn532_bridge.SerialBridge()',
      'fs = FakeSer()',
      'b._ser = fs',
      'q = b.subscribe()',
      'stop = threading.Event()',
      't0 = time.monotonic()',
      'th = threading.Thread(target=b._read_loop, args=(fs, stop), daemon=True)',
      'th.start()',
      'got = q.get(timeout=0.5)',
      'dt_ms = (time.monotonic() - t0) * 1000.0',
      'stop.set()',
      'th.join(timeout=0.2)',
      'assert got == ACK, got',
      'assert dt_ms < 12.0, f"Expected immediate <12ms stream drain, took {dt_ms:.2f}ms"',
      'b.write(CMD, flush=True)',
      'assert fs.events == ["flush", ("write", CMD), "ser_flush"], fs.events',
      'print("BRIDGE_OK")',
    ].join('\n');
    const pyCheck = cpNode.execFileSync('python3', ['-c', pyScript], { cwd: repoRoot, encoding: 'utf8' });
    assert.equal(pyCheck.trim(), 'BRIDGE_OK');
  });
});

describe('Suite 47: Complete PN532 Error/Register Docs, Smartcard/Type 5 CHIP_DOCS, Type 5 & Layer-3 Memory Explorer & Full HTML Tooltip Audit', () => {
  it('covers all 28 UM0701-02 PN532 error codes (including 0x2F) and documents key CIU & SFR hardware registers', async () => {
    const { ERROR_CODES, CIU_REGISTER_DOCS, lookupRegisterDoc } = await import('../js/constants.js');
    const expectedErrorCodes = [
      0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09, 0x0A, 0x0B, 0x0D, 0x0E,
      0x10, 0x12, 0x13, 0x14, 0x23, 0x25, 0x26, 0x27, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
    ];
    for (const code of expectedErrorCodes) {
      assert.ok(ERROR_CODES[code] && ERROR_CODES[code].length > 5, `Missing ERROR_CODES[0x${code.toString(16)}]`);
    }
    for (const reg of [0x6301, 0x6302, 0x6303, 0x6304, 0x6305, 0x6307, 0x6308, 0x630C, 0x6314, 0x6315, 0x6316, 0x6317, 0x6318, 0x6319, 0x633D, 0xFFB0, 0xFFF7]) {
      assert.ok(CIU_REGISTER_DOCS[reg], `Missing CIU_REGISTER_DOCS[0x${reg.toString(16)}]`);
      const looked = lookupRegisterDoc(reg.toString(16));
      assert.equal(looked.addr, reg);
      assert.ok(looked.name.length > 3 && looked.summary.length > 20);
    }
  });

  it('provides dedicated CHIP_DOCS for EMV, ePassport, FIDO2, OpenPGP, PIV, ASK CTS & Type 5 SLIX chips without generic fallback', () => {
    for (const chipName of [
      'Contactless EMV / Smart Card',
      'ICAO 9303 ePassport / eMRTD',
      'FIDO2 / YubiKey Security Key',
      'OpenPGP Smartcard',
      'NIST PIV Smartcard',
      'ASK CTS512B',
      'ASK CTS256B',
      'ICODE SLIX',
      'ICODE SLIX2',
      'ICODE SLI',
      'ISO 15693 (Type 5)',
      'Raw NDEF File',
      'Unknown Tag',
    ]) {
      assert.ok(CHIP_DOCS[chipName] && CHIP_DOCS[chipName].length > 40, `Missing dedicated CHIP_DOCS[${chipName}]`);
    }
  });

  it('decodes ISO 15693 Type 5 Capability Container + NDEF TLV blocks in describeType2Byte without Type 2 Page 0 UID mislabeling', () => {
    const slixTag = importFlipperNfc([
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: ISO15693-3',
      'UID: E0 04 01 00 55 AA 12 34',
      'Block count: 4',
      'Block size: 4',
      'Data content: E1 40 0E 01 03 07 D1 01 03 54 02 65 6E 68 69 FE',
      'Security status: 00 00 00 00',
    ].join('\n'));
    assert.equal(slixTag.family, 'type5');

    // Block 0 must be documented as Type 5 Capability Container (0xE1), NOT Type 2 UID0..UID2 + BCC0!
    const role0 = describeType2PageRole(slixTag, 0);
    assert.equal(role0, 'cc · Type 5 CC');
    const ccMagicDoc = describeType2Byte(slixTag, 0, 0);
    assert.ok(ccMagicDoc.title.includes('Type 5 Capability Container'), ccMagicDoc.title);
    assert.equal(ccMagicDoc.title.includes('UID Bytes'), false);
    assert.ok(ccMagicDoc.byteDesc.includes('0xE1'));

    const cc1Doc = describeType2Byte(slixTag, 0, 1);
    assert.ok(cc1Doc.bits.some((b) => b.name === 'VER_MAJOR'));
    assert.ok(cc1Doc.bits.some((b) => b.name === 'WRITE_ACC'));

    const cc2Doc = describeType2Byte(slixTag, 0, 2);
    assert.ok(cc2Doc.byteDesc.includes('112 bytes'), cc2Doc.byteDesc);

    const cc3Doc = describeType2Byte(slixTag, 0, 3);
    assert.ok(cc3Doc.bits.some((b) => b.name === 'MBREAD' && b.active === true));

    // Block 1 Byte 0 (0x03) must decode as NDEF Message TLV (0x03), NOT Type 2 UID3!
    const blk1Byte0 = describeType2Byte(slixTag, 1, 0);
    assert.ok(blk1Byte0.title.includes('NDEF Message TLV'), blk1Byte0.title);
    assert.equal(blk1Byte0.byteName.includes('UID3'), false);
  });

  it('builds bit-level Structured Memory Explorer sections for Layer-3 ISO 14443-3B (ATQB/ATTRIB) and ISO 14443-3A (ATQA/SAK/UID/ATS) tokens', async () => {
    const { buildStructuredMemorySections, describeStructuredMemoryByte } = await import('../js/memdocs.js');

    const slixForStruct = importFlipperNfc([
      'Filetype: Flipper NFC device',
      'Version: 4',
      'Device type: SLIX',
      'UID: E0 04 01 00 55 AA 12 34',
      'Block count: 4',
      'Block size: 4',
      'Data content: E1 40 0E 01 03 07 D1 01 03 54 02 65 6E 68 69 FE',
      'Security status: 00 00 00 01',
    ].join('\n'));
    const secsT5 = buildStructuredMemorySections(slixForStruct);
    assert.equal(secsT5.length, 2);
    assert.equal(secsT5[0].id, 't5_uid');
    assert.equal(secsT5[1].id, 't5_blocks');
    const uidMfg = describeStructuredMemoryByte(slixForStruct, 't5_uid', 0, 1);
    assert.ok(uidMfg.byteDesc.includes('NXP Semiconductors'));
    const blk0Cc = describeStructuredMemoryByte(slixForStruct, 't5_blocks', 0, 0);
    assert.ok(blk0Cc.title.includes('Type 5 Capability Container'));

    const tag3b = {
      family: 'iso14443_3b',
      protocol: 'ISO14443-B',
      chip: 'ISO 14443-3B Tag',
      uid: '11 22 33 44',
      uid_compact: '11223344',
      atqb_hex: '50 11 22 33 44 00 AB CD 01 77 81 B1',
      attrib_hex: '01',
      pages: [],
      sectors: [],
    };
    const secs3b = buildStructuredMemorySections(tag3b);
    assert.equal(secs3b.length, 2);
    assert.equal(secs3b[0].id, 't3b_atqb');
    assert.equal(secs3b[0].platform, 'layer3');
    const b0 = describeStructuredMemoryByte(tag3b, 't3b_atqb', 0, 0);
    assert.ok(b0.byteName.includes('0x50'));
    const b10 = describeStructuredMemoryByte(tag3b, 't3b_atqb', 0, 10);
    assert.ok(b10.bits.some((x) => x.name === 'MAX_FRAME'));
    assert.ok(b10.bits.some((x) => x.name === 'PROT_TYPE'));

    const tag3a = {
      family: 'iso14443_3a',
      protocol: 'ISO14443-A',
      chip: 'ISO 14443-3A (UID-Only Tag)',
      uid: '04 AA BB CC DD 11 22',
      uid_compact: '04AABBCCDD1122',
      atqa: '00 44',
      sak: '0x00',
      ats_hex: '05 78 80 71 02',
      pages: [],
      sectors: [],
    };
    const secs3a = buildStructuredMemorySections(tag3a);
    assert.equal(secs3a.length, 2);
    assert.equal(secs3a[0].id, 't3a_anticoll');
    const atqa1 = describeStructuredMemoryByte(tag3a, 't3a_anticoll', 0, 1);
    assert.ok(atqa1.bits.some((x) => x.name === 'UID_SIZE'));
    const uid0 = describeStructuredMemoryByte(tag3a, 't3a_anticoll', 0, 3);
    assert.ok(uid0.byteDesc.includes('NXP Semiconductors'));
    const atsT0 = describeStructuredMemoryByte(tag3a, 't3a_ats', 0, 1);
    assert.ok(atsT0.bits.some((x) => x.name === 'FSCI'));

    // Verify 100% interactive control tooltip coverage across index.html & updated README corpus/Android Beam docs
    const fsNode = await import('node:fs');
    const html = fsNode.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    const readme = fsNode.readFileSync(new URL('../README.md', import.meta.url), 'utf8');
    assert.ok(html.includes('urn:nfc:sn:handover'));
    assert.ok(html.includes('describeRegister(regAddr)'));
    assert.ok(readme.includes('fetch_nfc_corpus.py'));
    assert.ok(readme.includes('validate_nfc_corpus.mjs'));
    assert.ok(readme.includes('BroadcastChannel'));
    assert.ok(readme.includes('urn:nfc:sn:handover'));
    assert.ok(readme.includes('CIU_TxAuto (0x6305)'));
    assert.ok(readme.includes('CIU_BitFraming (0x633D)'));
  });

  it('documents MIFARE Ultralight AES key pages, NTAG213 TT TagTamper TT_MSG, Ultralight EV1 CFG0 & Ultralight Nano in describeType2Byte', () => {
    const mkPages = (n) => Array.from({ length: n }, (_, p) => ({ page: p, hex: '00 00 00 00', ascii: '....', region: 'config' }));

    // 1. MIFARE Ultralight AES: Pages 48-51 DataProtKey, 52-55 UIDRetrKey, 56-59 OriginalityKey
    const ulAes = { family: 'type2', chip: 'MIFARE Ultralight AES', pages: mkPages(60) };
    assert.ok(describeType2Byte(ulAes, 48, 0).title.includes('DataProtKey'));
    assert.ok(describeType2Byte(ulAes, 52, 1).title.includes('UIDRetrKey'));
    assert.ok(describeType2Byte(ulAes, 56, 2).title.includes('OriginalityKey'));

    // 2. NTAG213 TT (both "NTAG213 TT" and "NTAG 213 TT" spellings): Page 45 TT_MSG
    const tt1 = { family: 'type2', chip: 'NTAG213 TT', pages: mkPages(46) };
    const tt2 = { family: 'type2', chip: 'NTAG 213 TT', pages: mkPages(46) };
    assert.ok(describeType2Byte(tt1, 45, 0).title.includes('TT_MSG'));
    assert.ok(describeType2Byte(tt2, 45, 3).byteName.includes('TT_MSG[3]'));

    // 3. MIFARE Ultralight EV1 (128B): Page 37 CFG0 (MOD & AUTH0, no NTAG mirroring)
    const ev1 = { family: 'type2', chip: 'MIFARE Ultralight EV1 (128B)', pages: mkPages(41) };
    ev1.pages[37].hex = '04 00 00 FF';
    const ev1Mod = describeType2Byte(ev1, 37, 0);
    assert.ok(ev1Mod.title.includes('Ultralight EV1 CFG0'));
    assert.ok(ev1Mod.bits.some((x) => x.name === 'STRG_MOD_EN'));

    // 4. MIFARE Ultralight Nano: 14 pages (user pages 4..13)
    const nano = { family: 'type2', chip: 'MIFARE Ultralight Nano', pages: mkPages(14) };
    assert.ok(describeType2Byte(nano, 13, 0).title.includes('Page 13'));
  });
});

describe('Suite 48: Teyleten V2.0 CH340E Profile, NULLLAB & Teyleten WebUSB OTG Drivers, RTS# Startup/Diagnostics & Bad-BCC CUID Unbricker', () => {
  it('auto-negotiates Teyleten CH340E (1a86:7523) with 64-byte Diagnose bursts and steps down to 460,800 bps when 921.6k has stop-bit/divisor skew', async () => {
    const t = new MockPN532Transport(new MockNTAG215());
    // Simulate Linux ch341 / CH340E stop-bit skew that passes short 16B pings at 921.6k but corrupts >=32B bursts
    t.maxCleanBaudRate = 460800;
    t.minBurstBytesToFail = 32;

    const drv = new PN532Driver();
    await drv.connect(t, {
      baudrate: 115200,
      autoTurbo: true,
      usbInfo: { vid: '1a86', pid: '7523' },
    });

    assert.equal(drv.boardProfile.id, 'teyleten_ch340e');
    assert.equal(drv.boardProfile.isTeyleten, true);
    assert.equal(drv.boardProfile.hardwiredHsu, true);
    assert.equal(drv.boardProfile.hasDipSwitch, false);
    assert.equal(drv.currentBaudRate, 460800);
    assert.ok(drv.lastTurboResult);
    assert.equal(drv.lastTurboResult.loopback.payloadBytes, 64);
    // Verify 1,288,000 bps was skipped completely on CH340E
    assert.equal(drv.lastTurboResult.attempts.some((a) => a.baud === 1288000), false);
    assert.equal(drv.lastTurboResult.attempts[0].baud, 921600);
    assert.equal(drv.lastTurboResult.attempts[0].ok, false);
    assert.equal(drv.lastTurboResult.attempts[1].baud, 460800);
    assert.equal(drv.lastTurboResult.attempts[1].ok, true);
    await drv.disconnect();
  });

  it('drives both Teyleten CH340E (1a86:7523) and NULLLAB CH343P (1a86:55d3) end-to-end over WebUsbTransport for Android Chrome OTG', async () => {
    const {
      WebUsbTransport, computeCh340BaudRegisters, buildCdcLineCoding, computeCh343VendorBaud,
    } = await import('../js/transports.js');

    // 1. Verify CH340E 12 MHz baud register math (921.6k exact 0xF387 +0.16% fix; 1.288M rejected at +3.52% error)
    const r921 = computeCh340BaudRegisters(921600);
    assert.equal(r921.reg1312, 0xF387);
    assert.equal(r921.reg0f2c, 0x00);
    assert.ok(Math.abs(r921.errorPct) < 0.25);
    const r460 = computeCh340BaudRegisters(460800);
    assert.ok(Math.abs(r460.errorPct) < 0.25);
    assert.throws(() => computeCh340BaudRegisters(1288000), /error too large/i);

    const cdc1288 = buildCdcLineCoding(1288000);
    assert.equal(cdc1288.length, 7);
    assert.equal(new DataView(cdc1288.buffer).getUint32(0, true), 1288000);
    assert.equal(cdc1288[6], 8);
    assert.ok(computeCh343VendorBaud(921600).index > 0);

    // Helper that wraps MockPN532Transport behind a simulated WebUSB USBDevice
    function createMockWebUsbDevice({ vendorId, productId, productName, cdcDualInterface = false }) {
      const backend = new MockPN532Transport(new MockNTAG215());
      backend.connected = true;
      const ctrlCalls = [];
      let pendingInWaiter = null;
      const rxChunks = [];

      const origPush = backend._pushBytes.bind(backend);
      backend._pushBytes = (chunk) => {
        origPush(chunk);
        if (pendingInWaiter) {
          const resolve = pendingInWaiter;
          pendingInWaiter = null;
          resolve({ status: 'ok', data: new DataView(chunk.slice().buffer) });
        } else {
          rxChunks.push(chunk.slice());
        }
      };

      const interfaces = cdcDualInterface
        ? [
            {
              interfaceNumber: 0,
              alternate: {
                interfaceClass: 0x02,
                endpoints: [{ endpointNumber: 1, direction: 'in', type: 'interrupt', packetSize: 16 }],
              },
            },
            {
              interfaceNumber: 1,
              alternate: {
                interfaceClass: 0x0A,
                endpoints: [
                  { endpointNumber: 2, direction: 'in', type: 'bulk', packetSize: 64 },
                  { endpointNumber: 2, direction: 'out', type: 'bulk', packetSize: 64 },
                ],
              },
            },
          ]
        : [
            {
              interfaceNumber: 0,
              alternate: {
                interfaceClass: 0xFF,
                endpoints: [
                  { endpointNumber: 2, direction: 'in', type: 'bulk', packetSize: 32 },
                  { endpointNumber: 2, direction: 'out', type: 'bulk', packetSize: 32 },
                ],
              },
            },
          ];

      let txAccum = new Uint8Array(0);
      const device = {
        vendorId,
        productId,
        productName,
        configuration: { configurationValue: 1, interfaces },
        async open() {},
        async selectConfiguration() {},
        async claimInterface() {},
        async releaseInterface() {},
        async close() {
          if (pendingInWaiter) {
            const r = pendingInWaiter;
            pendingInWaiter = null;
            r({ status: 'ok', data: new DataView(new ArrayBuffer(0)) });
          }
        },
        async controlTransferIn(setup, length) {
          ctrlCalls.push({ dir: 'in', ...setup, length });
          return { status: 'ok', data: new DataView(new Uint8Array([0x31, 0x00]).buffer) };
        },
        async controlTransferOut(setup, data) {
          ctrlCalls.push({ dir: 'out', ...setup, data: data ? new Uint8Array(data) : null });
          if (setup.requestType === 'class' && setup.request === 0x20 && data && data.byteLength === 7) {
            backend.baudRate = new DataView(data.buffer, data.byteOffset, 7).getUint32(0, true);
          } else if (setup.requestType === 'vendor' && setup.request === 0x9A && setup.value === 0x1312) {
            if (setup.index === 0xF387) backend.baudRate = 921600;
            else if ((setup.index & 0xFF00) === 0xCC00) backend.baudRate = 460800;
            else if ((setup.index & 0xFF00) === 0xE600) backend.baudRate = 230400;
            else if ((setup.index & 0xFF00) === 0xCC00 || setup.index === 0xCC83) backend.baudRate = 115200;
            // Sync host baud tracker with WebUsbTransport.baudRate via next write
          }
          return { status: 'ok' };
        },
        async transferOut(_ep, chunk) {
          // Reassemble chunked USB bulk packets before feeding PN532 mock parser
          txAccum = concatBytes(txAccum, new Uint8Array(chunk));
          // Sync simulated UART line speed from WebUsbTransport
          backend.baudRate = backend.pn532BaudRate;
          while (txAccum.length > 0) {
            // Strip leading wakeup 0x55/0x00 preamble before 00 00 FF frame start
            if (txAccum.length >= 6 && equalBytes(txAccum.slice(0, 6), new Uint8Array([0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00]))) {
              await backend.write(txAccum.slice(0, 6));
              txAccum = txAccum.slice(6);
              continue;
            }
            let start = -1;
            for (let i = 0; i + 4 < txAccum.length; i++) {
              if (txAccum[i] === 0x00 && txAccum[i + 1] === 0xFF && ((txAccum[i + 2] + txAccum[i + 3]) & 0xFF) === 0) {
                start = i;
                break;
              }
            }
            if (start < 0) break;
            const len = txAccum[start + 2];
            const frameEnd = start + 4 + len + 2;
            if (txAccum.length < frameEnd) break;
            const frame = txAccum.slice(Math.max(0, start - 1), frameEnd);
            txAccum = txAccum.slice(frameEnd);
            await backend.write(frame);
          }
          return { status: 'ok', bytesWritten: chunk.byteLength };
        },
        async transferIn() {
          if (rxChunks.length) {
            const c = rxChunks.shift();
            return { status: 'ok', data: new DataView(c.buffer) };
          }
          return new Promise((resolve) => { pendingInWaiter = resolve; });
        },
      };
      return { device, ctrlCalls, backend };
    }

    // 2. Test Teyleten V2.0 CH340E over WebUSB
    const teyUsb = createMockWebUsbDevice({ vendorId: 0x1A86, productId: 0x7523, productName: 'USB Serial', cdcDualInterface: false });
    const drvTey = new PN532Driver();
    const fwTey = await drvTey.connect(new WebUsbTransport(), { device: teyUsb.device, settleMs: 5, autoTurbo: true });
    assert.equal(fwTey.icName, 'PN532');
    assert.equal(drvTey.boardProfile.id, 'teyleten_ch340e');
    assert.equal(drvTey.currentBaudRate, 921600);
    assert.ok(drvTey.transport.label.includes('WebUSB (Teyleten V2 CH340E'));
    // Verify DTR=false & RTS=false active-low 0xA4 control transfer (~0 & 0xFFFF = 0xFFFF)
    assert.ok(teyUsb.ctrlCalls.some((c) => c.request === 0xA4 && c.value === 0xFFFF));
    await drvTey.pulseHardwareReset({ pulseMs: 5, bootMs: 10 });
    // Verify RTS pulse asserted bit 0x40 low (~0x40 & 0xFFFF = 0xFFBF) then released (0xFFFF)
    assert.ok(teyUsb.ctrlCalls.some((c) => c.request === 0xA4 && c.value === 0xFFBF));
    await drvTey.disconnect();

    // 3. Test NULLLAB CH343P over WebUSB (CDC-ACM dual interface @ 1,288,000 bps Turbo HSU!)
    const nlUsb = createMockWebUsbDevice({ vendorId: 0x1A86, productId: 0x55D3, productName: 'USB Single Serial', cdcDualInterface: true });
    const drvNl = new PN532Driver();
    const fwNl = await drvNl.connect(new WebUsbTransport(), { device: nlUsb.device, settleMs: 5, autoTurbo: true });
    assert.equal(fwNl.icName, 'PN532');
    assert.equal(drvNl.boardProfile.id, 'nulllab_ch343p');
    assert.equal(drvNl.currentBaudRate, 1288000);
    assert.ok(drvNl.transport.label.includes('WebUSB (NULLLAB CH343P'));
    // Verify CDC SET_CONTROL_LINE_STATE (0x22) value=0 (DTR=0, RTS=0) and SET_LINE_CODING (0x20) 1,288,000 bps
    assert.ok(nlUsb.ctrlCalls.some((c) => c.requestType === 'class' && c.request === 0x22 && c.value === 1));
    assert.ok(nlUsb.ctrlCalls.some((c) => c.requestType === 'class' && c.request === 0x20 && c.data && new DataView(c.data.buffer).getUint32(0, true) === 1288000));
    await drvNl.disconnect();
  });

  it('recovers wedged PN532 silicon via automatic RTS# reset pulse and classifies brltty, charge-cable, Android OTG, and DIP diagnostics', async () => {
    const { diagnoseConnectionFailure } = await import('../js/pn532.js');
    const cpNode = await import('node:child_process');

    // 1. Wedged PN532 recovers automatically during connect() via RTS# pulseReset
    const wedged = new MockPN532Transport(new MockNTAG215());
    wedged.wedgedUntilReset = true;
    const drv = new PN532Driver();
    const fw = await drv.connect(wedged, { baudrate: 115200, usbInfo: { vid: '1a86', pid: '7523' } });
    assert.equal(fw.firmware, '1.6');
    assert.equal(wedged.resetPulses, 1);
    assert.deepEqual(wedged.signals, { dataTerminalReady: false, requestToSend: false });
    await drv.disconnect();

    // 2. Verify Python bridge pre-clears DTR=False & RTS=False prior to ser.open()
    const repoRoot = new URL('..', import.meta.url).pathname;
    const pyCheck = cpNode.execFileSync('python3', ['-c', [
      'import sys, types; m = types.ModuleType("serial"); m.EIGHTBITS = 8; m.PARITY_NONE = "N"; m.STOPBITS_ONE = 1; m.SerialException = Exception; tl = types.ModuleType("serial.tools.list_ports"); tl.comports = lambda: []; sys.modules["serial"] = m; sys.modules["serial.tools"] = types.ModuleType("serial.tools"); sys.modules["serial.tools.list_ports"] = tl; import pn532_bridge',
      'events = []',
      'class FakeSerial:',
      '    def __init__(self):',
      '        self.dtr = True; self.rts = True; self.is_open = False; self.in_waiting = 0',
      '    def open(self):',
      '        events.append(("open_signals", self.dtr, self.rts)); self.is_open = True',
      '    def reset_input_buffer(self): events.append("flush")',
      '    def read(self, n=1): import time; time.sleep(0.01); return b""',
      '    def close(self): self.is_open = False',
      'pn532_bridge.serial.Serial = FakeSerial',
      'b = pn532_bridge.SerialBridge()',
      'b.open(port="/dev/ttyUSB0", baudrate=115200, settle_ms=5)',
      'b.pulse_reset(pulse_ms=5, boot_ms=10)',
      'b.close()',
      'assert events[0] == ("open_signals", False, False), events',
      'print("RTS_SAFE_OK")',
    ].join('\n')], { cwd: repoRoot, encoding: 'utf8' });
    assert.equal(pyCheck.trim(), 'RTS_SAFE_OK');

    // 3. Verify diagnoseConnectionFailure classifications
    const dAndroid = diagnoseConnectionFailure(new Error('Web Serial unsupported'), {
      transportMode: 'webserial',
      userAgent: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/131.0',
      webSerialSupported: false,
      webUsbSupported: true,
    });
    assert.equal(dAndroid.category, 'android_use_webusb');
    assert.equal(dAndroid.suggestTransport, 'webusb');

    const dBrltty = diagnoseConnectionFailure(Object.assign(new Error('Failed to open serial port'), { name: 'NetworkError' }), {
      transportMode: 'webserial',
      usbInfo: { vid: '1a86', pid: '7523' },
      userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0',
      webSerialSupported: true,
      webUsbSupported: true,
    });
    assert.equal(dBrltty.category, 'port_busy_or_permission');
    assert.ok(dBrltty.hints.some((h) => h.includes('brltty')));

    const dCable = diagnoseConnectionFailure(Object.assign(new Error('No port selected by the user.'), { name: 'NotFoundError' }), {
      transportMode: 'webserial',
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
      webSerialSupported: true,
      webUsbSupported: true,
    });
    assert.equal(dCable.category, 'no_device_enumerated');
    assert.ok(dCable.hints.some((h) => h.includes('charge-only')));

    const dDesktopUsb = diagnoseConnectionFailure(Object.assign(new Error('Unable to claim interface.'), { name: 'SecurityError' }), {
      transportMode: 'webusb',
      userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)',
      webSerialSupported: true,
      webUsbSupported: true,
    });
    assert.equal(dDesktopUsb.category, 'webusb_claimed_by_os');
    assert.equal(dDesktopUsb.suggestTransport, 'webserial');
  });

  it('detects CUID vs Locked Block 0, falls back from Key A to Key B on Block 0 writes, and unbricks Bad-BCC CUID (9-bit Crypto1), Bad-SAK & Type 2 tags', async () => {
    const {
      Crypto1Cipher, crypto1PrngSuccessor, computeIso14443aCrc,
      pack9BitParityStream, unpack9BitParityStream,
      probeMagicCardCapabilities, writeMagicUid, unbrickMagicCard,
    } = await import('../js/ciuhacks.js');

    // 1. Verify ISO 14443-A CRC_A & 9-bit parity pack/unpack round-trip
    assert.deepEqual(computeIso14443aCrc(new Uint8Array([0x60, 0x00])), new Uint8Array([0xF5, 0x7B]));
    const sampleBytes = new Uint8Array([0x93, 0x70, 0x99, 0x64, 0x00, 0x20, 0x00]);
    const samplePar = [1, 0, 1, 1, 0, 0, 1];
    const packed = pack9BitParityStream(sampleBytes, samplePar);
    const unpacked = unpack9BitParityStream(packed.frame, packed.txLastBits);
    assert.deepEqual(unpacked.bytes, sampleBytes);
    assert.deepEqual(unpacked.parityBits, samplePar);

    // 2. Build realistic MIFARE Classic Gen2 CUID / Locked simulator supporting BOTH InDataExchange AND raw 9-bit Crypto1 InCommunicateThru
    class MockCuidCard {
      constructor({
        block0Hex = '11223344000804006263646566676869',
        keyAHex = 'A0A1A2A3A4A5',
        keyBHex = 'B0B1B2B3B4B5',
        allowWriteKeyA = false,
        allowWriteKeyB = true,
        block0Locked = false,
        failRatsWithoutAts = false,
      } = {}) {
        this.blocks = Array.from({ length: 64 }, () => new Uint8Array(16));
        this.blocks[0] = parseHex(block0Hex);
        this.keyA = parseHex(keyAHex);
        this.keyB = parseHex(keyBHex);
        this.allowWriteKeyA = allowWriteKeyA;
        this.allowWriteKeyB = allowWriteKeyB;
        this.block0Locked = block0Locked;
        this.failRatsWithoutAts = failRatsWithoutAts;
        this.authedRole = null;
        this.rawSelected = false;
        this.rawCipher = null;
        this.rawAuthPendingKey = null;
        this.rawAuthPendingRole = null;
        this.rawNtWord = 0x12345678;
        this.rawPendingWriteBlock = null;
      }

      get uid() { return this.blocks[0].slice(0, 4); }
      get sak() { return this.blocks[0][5]; }
      get atqa() { return new Uint8Array([this.blocks[0][7], this.blocks[0][6]]); }

      hasInvalidBcc() {
        const b = this.blocks[0];
        return ((b[0] ^ b[1] ^ b[2] ^ b[3]) & 0xFF) !== b[4];
      }

      onRfOff() {
        this.authedRole = null;
        this.rawSelected = false;
        this.rawCipher = null;
        this.rawPendingWriteBlock = null;
      }

      onResetSelection() {
        this.authedRole = null;
      }

      exchange(tx) {
        if (tx[0] === 0x60 && tx[1] === 0x00) {
          if (equalBytes(tx.slice(2, 8), this.keyA)) { this.authedRole = 'A'; return { status: 0, data: new Uint8Array(0) }; }
          this.authedRole = null;
          return { status: 0x14, data: new Uint8Array(0) };
        }
        if (tx[0] === 0x61 && tx[1] === 0x00) {
          if (equalBytes(tx.slice(2, 8), this.keyB)) { this.authedRole = 'B'; return { status: 0, data: new Uint8Array(0) }; }
          this.authedRole = null;
          return { status: 0x14, data: new Uint8Array(0) };
        }
        if (tx[0] === 0x30) {
          if (!this.authedRole) return { status: 0x14, data: new Uint8Array(0) };
          return { status: 0, data: this.blocks[tx[1]].slice() };
        }
        if (tx[0] === 0xA0) {
          if (!this.authedRole) return { status: 0x14, data: new Uint8Array(0) };
          const blk = tx[1];
          if (blk === 0 && this.block0Locked) { this.authedRole = null; return { status: 0x01, data: new Uint8Array(0) }; }
          if (this.authedRole === 'A' && !this.allowWriteKeyA) { this.authedRole = null; return { status: 0x01, data: new Uint8Array(0) }; }
          if (this.authedRole === 'B' && !this.allowWriteKeyB) { this.authedRole = null; return { status: 0x01, data: new Uint8Array(0) }; }
          this.blocks[blk] = tx.slice(2, 18);
          return { status: 0, data: new Uint8Array(0) };
        }
        return { status: 0x01, data: new Uint8Array(0) };
      }

      communicateThru(tx, regs) {
        const parityDisabled = Boolean((regs[0x630D] ?? 0) & 0x10);
        const txLastBits = (regs[0x633D] ?? 0) & 0x07;

        // 7-bit WUPA (0x52) or REQA (0x26)
        if (!parityDisabled && txLastBits === 7 && tx.length === 1 && (tx[0] === 0x52 || tx[0] === 0x26)) {
          this.rawSelected = false;
          this.rawCipher = null;
          this.rawAuthPendingKey = null;
          this.rawPendingWriteBlock = null;
          return { status: 0, data: this.atqa };
        }
        // CL1 Anticollision 93 20 -> returns raw 5 bytes Block0[0..4] (including corrupted BCC!)
        if (!parityDisabled && tx.length === 2 && tx[0] === 0x93 && tx[1] === 0x20) {
          return { status: 0, data: this.blocks[0].slice(0, 5) };
        }
        // CL1 Select 93 70 + 5B CL1 + 2B CRC_A
        if (!parityDisabled && tx.length === 9 && tx[0] === 0x93 && tx[1] === 0x70) {
          const crc = computeIso14443aCrc(tx.slice(0, 7));
          if (equalBytes(tx.slice(2, 7), this.blocks[0].slice(0, 5)) && equalBytes(tx.slice(7, 9), crc)) {
            this.rawSelected = true;
            const sakBody = new Uint8Array([this.sak]);
            return { status: 0, data: concatBytes(sakBody, computeIso14443aCrc(sakBody)) };
          }
          return { status: 0x01, data: new Uint8Array(0) };
        }
        // Plaintext Auth A (60 00) / Auth B (61 00) + CRC_A -> returns 4-byte plaintext challenge nt
        if (!parityDisabled && this.rawSelected && tx.length === 4 && (tx[0] === 0x60 || tx[0] === 0x61) && tx[1] === 0x00) {
          const crc = computeIso14443aCrc(tx.slice(0, 2));
          if (!equalBytes(tx.slice(2, 4), crc)) return { status: 0x01, data: new Uint8Array(0) };
          this.rawAuthPendingRole = tx[0] === 0x61 ? 'B' : 'A';
          this.rawAuthPendingKey = tx[0] === 0x61 ? this.keyB : this.keyA;
          this.rawCipher = null;
          return { status: 0, data: new Uint8Array([0x12, 0x34, 0x56, 0x78]) };
        }
        // Encrypted 9-bit Crypto1 frames (ParityDisable = 1)
        if (parityDisabled && this.rawSelected) {
          const unp = unpack9BitParityStream(tx, txLastBits);
          // Step A: 8-byte {nr}{ar} handshake (72 bits)
          if (!this.rawCipher && this.rawAuthPendingKey && unp.bytes.length === 8) {
            const c = new Crypto1Cipher(this.rawAuthPendingKey);
            const u = this.uid;
            const uidWord = (((u[0] << 24) | (u[1] << 16) | (u[2] << 8) | u[3]) >>> 0);
            c.clockWordBe((uidWord ^ this.rawNtWord) >>> 0, false);
            const nrDec = c.decryptFrame(unp.bytes.slice(0, 4), unp.parityBits.slice(0, 4), true);
            const arDec = c.decryptFrame(unp.bytes.slice(4, 8), unp.parityBits.slice(4, 8), false);
            const expAr = crypto1PrngSuccessor(this.rawNtWord, 64);
            const gotAr = (((arDec.plainBytes[0] << 24) | (arDec.plainBytes[1] << 16) | (arDec.plainBytes[2] << 8) | arDec.plainBytes[3]) >>> 0);
            if (!nrDec.parityOk || !arDec.parityOk || gotAr !== expAr) {
              this.rawAuthPendingKey = null;
              return { status: 0x01, data: new Uint8Array(0) };
            }
            this.rawCipher = c;
            const atWord = crypto1PrngSuccessor(this.rawNtWord, 96);
            const atBytes = new Uint8Array([(atWord >>> 24) & 0xFF, (atWord >>> 16) & 0xFF, (atWord >>> 8) & 0xFF, atWord & 0xFF]);
            const atEnc = c.encryptFrame(atBytes);
            return { status: 0, data: atEnc.packed.frame, rxLastBits: atEnc.packed.txLastBits };
          }
          // Step B: Encrypted 4-byte Write command [A0, blk, crc0, crc1] (36 bits)
          if (this.rawCipher && this.rawPendingWriteBlock === null && unp.bytes.length === 4) {
            const cmdDec = this.rawCipher.decryptFrame(unp.bytes, unp.parityBits, false);
            const crc = computeIso14443aCrc(cmdDec.plainBytes.slice(0, 2));
            if (!cmdDec.parityOk || cmdDec.plainBytes[0] !== 0xA0 || !equalBytes(cmdDec.plainBytes.slice(2, 4), crc)) {
              this.rawCipher = null;
              return { status: 0x01, data: new Uint8Array(0) };
            }
            const canWrite = !this.block0Locked && (this.rawAuthPendingRole === 'B' ? this.allowWriteKeyB : this.allowWriteKeyA);
            if (!canWrite) {
              const nack = this.rawCipher.encryptNibble(0x04);
              this.rawCipher = null;
              return { status: 0, data: new Uint8Array([nack]), rxLastBits: 4 };
            }
            this.rawPendingWriteBlock = cmdDec.plainBytes[1];
            const ack = this.rawCipher.encryptNibble(0x0A);
            return { status: 0, data: new Uint8Array([ack]), rxLastBits: 4 };
          }
          // Step C: Encrypted 18-byte Data + CRC_A (162 bits)
          if (this.rawCipher && this.rawPendingWriteBlock !== null && unp.bytes.length === 18) {
            const dataDec = this.rawCipher.decryptFrame(unp.bytes, unp.parityBits, false);
            const crc = computeIso14443aCrc(dataDec.plainBytes.slice(0, 16));
            if (!dataDec.parityOk || !equalBytes(dataDec.plainBytes.slice(16, 18), crc)) {
              this.rawCipher = null;
              return { status: 0x01, data: new Uint8Array(0) };
            }
            this.blocks[this.rawPendingWriteBlock] = dataDec.plainBytes.slice(0, 16);
            this.rawPendingWriteBlock = null;
            const ack = this.rawCipher.encryptNibble(0x0A);
            return { status: 0, data: new Uint8Array([ack]), rxLastBits: 4 };
          }
        }
        return { status: 0x01, data: new Uint8Array(0) };
      }
    }

    // 3. Part 4.1 & 4.2: Detect Gen2 CUID (Key-B-only 878787 ACL) vs Locked FUID, and write Block 0 via automatic Key A -> Key B fallback
    const cuidCard = new MockCuidCard({
      block0Hex: '11223344440804006263646566676869', // 11^22^33^44 = 0x44 (valid BCC!)
      keyAHex: 'A0A1A2A3A4A5',
      keyBHex: 'B0B1B2B3B4B5',
      allowWriteKeyA: false,
      allowWriteKeyB: true,
    });
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(cuidCard));

    const probeCuid = await probeMagicCardCapabilities(drv, {
      keyHex: 'A0A1A2A3A4A5',
      keyBHex: 'B0B1B2B3B4B5',
    });
    assert.equal(probeCuid.detected, 'gen2');
    assert.equal(probeCuid.subType, 'gen2_cuid');
    assert.equal(probeCuid.isCuidWritable, true);
    assert.equal(probeCuid.writableViaKeyA, false);
    assert.equal(probeCuid.writableViaKeyB, true);
    assert.equal(probeCuid.bambuAmsSafe, false);

    // Locked Block 0 card must report standard_locked & bambuAmsSafe: true
    cuidCard.block0Locked = true;
    const probeLocked = await probeMagicCardCapabilities(drv, {
      keyHex: 'A0A1A2A3A4A5',
      keyBHex: 'B0B1B2B3B4B5',
    });
    assert.equal(probeLocked.detected, 'standard_locked');
    assert.equal(probeLocked.isCuidWritable, false);
    assert.equal(probeLocked.bambuAmsSafe, true);
    cuidCard.block0Locked = false;

    // Part 4.2: writeMagicUid automatically falls back from Key A (write denied) to Key B!
    const wrKeyB = await writeMagicUid(drv, {
      mode: 'gen2',
      uidHex: 'CAFEF00D',
      keyHex: 'A0A1A2A3A4A5',
      keyBHex: 'B0B1B2B3B4B5',
      keyType: 'auto',
    });
    assert.equal(wrKeyB.authKeyTypeUsed, 'B');
    assert.equal(wrKeyB.uid, 'CA FE F0 0D');
    assert.equal(cuidCard.hasInvalidBcc(), false);

    // 4. Part 4.3A: Brick the CUID card with real Bambu AMS 2 Pro corrupted-BCC vector (9964002000000000..., BCC=0x00 != 0xDD)
    cuidCard.blocks[0] = parseHex('99640020000000003E000000F3630208');
    assert.equal(cuidCard.hasInvalidBcc(), true);
    assert.equal((await drv.inListPassiveTarget(1, 0x00)).length, 0, 'Standard InListPassiveTarget must fail on bad BCC');

    const probeBricked = await probeMagicCardCapabilities(drv, {
      keyHex: 'A0A1A2A3A4A5',
      keyBHex: 'B0B1B2B3B4B5',
    });
    assert.equal(probeBricked.detected, 'bricked_bcc');
    assert.equal(probeBricked.isBricked, true);
    assert.equal(probeBricked.uid, '99 64 00 20');

    // Unbrick via raw 93 20 / 93 70 + CIU_ManualRCV 9-bit software Crypto1 (Key B)!
    const unbrickRes = await unbrickMagicCard(drv, {
      strategy: 'auto',
      targetUidHex: '99640020',
      sakHex: '08',
      atqaHex: '0400',
      keyHex: 'A0A1A2A3A4A5',
      keyBHex: 'B0B1B2B3B4B5',
    });
    assert.equal(unbrickRes.unbricked, true);
    assert.equal(unbrickRes.verified, true);
    assert.equal(unbrickRes.keyTypeUsed, 'B');
    assert.equal(cuidCard.hasInvalidBcc(), false);
    assert.equal(cuidCard.blocks[0][4], 0x99 ^ 0x64 ^ 0x00 ^ 0x20);
    assert.equal((await drv.inListPassiveTarget(1, 0x00)).length, 1, 'Card must enumerate normally after unbricking');

    // 5. Part 4.3B: Soft-bricked SAK=0x28 without ATS (stalls standard fAutomaticRATS polling)
    cuidCard.blocks[0][5] = 0x28;
    cuidCard.failRatsWithoutAts = true;
    assert.equal((await drv.inListPassiveTarget(1, 0x00)).length, 0);
    const probeSakBrick = await probeMagicCardCapabilities(drv);
    assert.equal(probeSakBrick.detected, 'bricked_sak_rats');

    const unbrickSak = await unbrickMagicCard(drv, {
      strategy: 'gen2_cuid',
      targetUidHex: '99640020',
      sakHex: '08',
      atqaHex: '0400',
      keyHex: 'A0A1A2A3A4A5',
      keyBHex: 'B0B1B2B3B4B5',
    });
    assert.equal(unbrickSak.unbricked, true);
    assert.equal(unbrickSak.verified, true);
    assert.equal(cuidCard.blocks[0][5], 0x08);

    // 6. Part 4.3C: Soft-bricked 7-byte Type 2 DirectWrite NTAG (corrupted BCC0 & BCC1)
    const pagesT2 = [
      new Uint8Array([0x04, 0xAA, 0xBB, 0xFF]), // bad BCC0 (expected 0x88^0x04^0xAA^0xBB = 0x9D)
      new Uint8Array([0x11, 0x22, 0x33, 0x44]),
      new Uint8Array([0xEE, 0x48, 0x00, 0x00]), // bad BCC1 (expected 0x11^0x22^0x33^0x44 = 0x44)
      new Uint8Array([0xE1, 0x10, 0x3E, 0x00]),
    ];
    const mockT2Brick = {
      atqa: new Uint8Array([0x00, 0x44]),
      sak: 0x00,
      get uid() { return new Uint8Array([pagesT2[0][0], pagesT2[0][1], pagesT2[0][2], pagesT2[1][0], pagesT2[1][1], pagesT2[1][2], pagesT2[1][3]]); },
      hasInvalidBcc() {
        const b0Ok = pagesT2[0][3] === ((0x88 ^ pagesT2[0][0] ^ pagesT2[0][1] ^ pagesT2[0][2]) & 0xFF);
        const b1Ok = pagesT2[2][0] === ((pagesT2[1][0] ^ pagesT2[1][1] ^ pagesT2[1][2] ^ pagesT2[1][3]) & 0xFF);
        return !(b0Ok && b1Ok);
      },
      communicateThru(tx, regs) {
        const txLast = (regs[0x633D] ?? 0) & 0x07;
        if (txLast === 7 && tx.length === 1 && (tx[0] === 0x52 || tx[0] === 0x26)) return { status: 0, data: new Uint8Array([0x00, 0x44]) };
        if (tx.length === 2 && tx[0] === 0x93 && tx[1] === 0x20) return { status: 0, data: new Uint8Array([0x88, pagesT2[0][0], pagesT2[0][1], pagesT2[0][2], pagesT2[0][3]]) };
        if (tx.length === 9 && tx[0] === 0x93 && tx[1] === 0x70) return { status: 0, data: new Uint8Array([0x04, 0xDA, 0x17]) };
        if (tx.length === 2 && tx[0] === 0x95 && tx[1] === 0x20) return { status: 0, data: new Uint8Array([pagesT2[1][0], pagesT2[1][1], pagesT2[1][2], pagesT2[1][3], pagesT2[2][0]]) };
        if (tx.length === 9 && tx[0] === 0x95 && tx[1] === 0x70) return { status: 0, data: new Uint8Array([0x00, 0xFE, 0x51]) };
        if (tx.length === 4 && tx[0] === 0x30 && tx[1] === 0x00) {
          const d = concatBytes(pagesT2[0], pagesT2[1], pagesT2[2], pagesT2[3]);
          return { status: 0, data: concatBytes(d, computeIso14443aCrc(d)) };
        }
        if (tx.length === 8 && tx[0] === 0xA2 && tx[1] <= 2) {
          pagesT2[tx[1]] = tx.slice(2, 6);
          return { status: 0, data: new Uint8Array([0x0A]) };
        }
        return { status: 1, data: new Uint8Array(0) };
      },
    };
    const drvT2 = new PN532Driver();
    await drvT2.connect(new MockPN532Transport(mockT2Brick));
    assert.equal((await drvT2.inListPassiveTarget(1, 0x00)).length, 0);
    const t2Res = await unbrickMagicCard(drvT2, {
      strategy: 'auto',
      targetUidHex: '04AABB11223344',
    });
    assert.equal(t2Res.unbricked, true);
    assert.equal(t2Res.verified, true);
    assert.equal(mockT2Brick.hasInvalidBcc(), false);
    assert.equal(pagesT2[2][1], 0x48, 'Type 2 internal byte must be preserved');
    await drvT2.disconnect();
    await drv.disconnect();

    // 7. UI Integrity checks for WebUSB, Teyleten CH340E profile, Connection Diagnostics & Card #17 Unbricker
    const fsNode = await import('node:fs');
    const html = fsNode.readFileSync(new URL('../index.html', import.meta.url), 'utf8');
    assert.ok(html.includes("connectFromModal('webusb')"));
    assert.ok(html.includes("toggleCloneCard('clone_unbrick')"));
    assert.ok(html.includes('runUnbrickMagicCard()'));
    assert.ok(html.includes('pulseHardwareResetAction()'));
    assert.ok(html.includes('boardProfile.isTeyleten'));
  });
});

describe('Suite 49: CP210x/FTDI/PL2303/ACR122U WebUSB, FeliCa Type 3 Emulation & Lite-S/Octopus, DESFire/424DNA/MIFARE Plus SL3, ePassport SM, PPS & Calypso/Clipper', () => {
  it('drives CP2102, FTDI FT232R (with 2B status stripping), Prolific PL2303 & ACS ACR122U (CCID) end-to-end over WebUsbTransport', async () => {
    const tr = await import('../js/transports.js');
    const c = await import('../js/constants.js');
    const { PN532Driver, buildPn532Frame, parsePn532Frame } = await import('../js/pn532.js');

    // 1. FTDI baud divisor & 2-byte status prefix stripping
    const ftdi115 = tr.computeFtdiBaudRegisters(115200);
    assert.ok(Math.abs(ftdi115.errorPct) < 0.5);
    const stripped = tr.stripFtdiStatusPackets(parseHex('0160 AA BB CC'), 64);
    assert.equal(fmtHexCompact(stripped), 'AABBCC');

    // 2. CCID Escape frame build & parse
    const esc = tr.buildCcidEscapeFrame(new Uint8Array([0x02]), 7);
    assert.equal(esc[0], 0x6B);
    assert.equal(esc[6], 7);
    assert.equal(fmtHexCompact(esc.slice(10)), 'FF00000002D402');
    const ccidResp = new Uint8Array([0x83, 0x08, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0xD5, 0x03, 0x32, 0x01, 0x06, 0x07, 0x90, 0x00]);
    const parsedCcid = tr.parseCcidEscapeResponse(ccidResp);
    assert.equal(parsedCcid.sw, '9000');
    assert.equal(fmtHexCompact(parsedCcid.pn532Payload), '0332010607');

    // Helper: create a mock WebUSB device that speaks PN532 HSU (or FTDI-prefixed or CCID-wrapped)
    function makeMockUsb({ vendorId, productId, interfaceClass = 0xFF, ftdiPrefix = false, ccid = false }) {
      const rxQueue = [];
      let waiter = null;
      const ctrlCalls = [];
      const pushRx = (u8) => {
        const chunk = ftdiPrefix ? concatBytes(new Uint8Array([0x01, 0x60]), u8) : u8;
        rxQueue.push(chunk);
        if (waiter) { const w = waiter; waiter = null; w(); }
      };
      return {
        vendorId, productId, manufacturerName: 'Mock', productName: 'PN532',
        configuration: {
          interfaces: [{
            interfaceNumber: 0,
            alternate: {
              interfaceClass,
              endpoints: [
                { type: 'bulk', direction: 'in', endpointNumber: 1, packetSize: 64 },
                { type: 'bulk', direction: 'out', endpointNumber: 2, packetSize: 64 },
              ],
            },
          }],
        },
        ctrlCalls,
        async open() {},
        async selectConfiguration() {},
        async claimInterface() {},
        async releaseInterface() {},
        async close() { if (waiter) { const w = waiter; waiter = null; w(); } },
        async controlTransferOut(setup, data) { ctrlCalls.push({ dir: 'out', setup, data }); return { status: 'ok' }; },
        async controlTransferIn(setup, len) { ctrlCalls.push({ dir: 'in', setup, len }); return { status: 'ok', data: new DataView(new Uint8Array(len).buffer) }; },
        async transferOut(_ep, data) {
          const u8 = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
          if (ccid) {
            // Expect PC_to_RDR_Escape 0x6B -> D4 <cmd>
            const cmd = u8[16];
            const seq = u8[6];
            let body = new Uint8Array([0xD5, (cmd + 1) & 0xFF]);
            if (cmd === 0x02) body = new Uint8Array([0xD5, 0x03, 0x32, 0x01, 0x06, 0x07]);
            const full = concatBytes(body, new Uint8Array([0x90, 0x00]));
            const hdr = new Uint8Array(10);
            hdr[0] = 0x83;
            new DataView(hdr.buffer).setUint32(1, full.length, true);
            hdr[6] = seq;
            pushRx(concatBytes(hdr, full));
            return { status: 'ok' };
          }
          let p;
          try { p = parsePn532Frame(u8); } catch { return { status: 'ok' }; }
          const cmd = p.payload[0];
          const respData = cmd === 0x02 ? new Uint8Array([0x32, 0x01, 0x06, 0x07]) : new Uint8Array(0);
          const frame = concatBytes(c.ACK_FRAME, buildPn532Frame(concatBytes(new Uint8Array([(cmd + 1) & 0xFF]), respData), c.TFI_PN532_TO_HOST));
          pushRx(frame);
          return { status: 'ok' };
        },
        async transferIn() {
          while (!rxQueue.length) await new Promise((r) => { waiter = r; });
          const next = rxQueue.shift();
          return { status: 'ok', data: new DataView(next.buffer, next.byteOffset, next.byteLength) };
        },
      };
    }

    // 3. Test CP2102, FTDI FT232R, Prolific PL2303, and ACS ACR122U CCID end-to-end
    const cases = [
      { name: 'cp210x', dev: makeMockUsb({ vendorId: 0x10C4, productId: 0xEA60, interfaceClass: 0xFF }), expectProto: 'cp210x' },
      { name: 'ftdi', dev: makeMockUsb({ vendorId: 0x0403, productId: 0x6001, interfaceClass: 0xFF, ftdiPrefix: true }), expectProto: 'ftdi' },
      { name: 'pl2303', dev: makeMockUsb({ vendorId: 0x067B, productId: 0x2303, interfaceClass: 0x02 }), expectProto: 'pl2303' },
      { name: 'acr122u_ccid', dev: makeMockUsb({ vendorId: 0x072F, productId: 0x2200, interfaceClass: 0x0B, ccid: true }), expectProto: 'acr122u_ccid' },
    ];
    for (const tc of cases) {
      const usbT = new tr.WebUsbTransport();
      const drv = new PN532Driver();
      await drv.connect(usbT, { baudrate: 115200, device: tc.dev, settleMs: 0 });
      assert.equal(usbT._protocol, tc.expectProto);
      const fw = await drv.getFirmwareVersion();
      assert.equal(fw.icName, 'PN532');
      assert.equal(fw.firmware, '1.6');
      await drv.disconnect();
    }
  });

  it('serves NFC Forum Type 3 FeliCa blocks (Check/Update/RequestSystemCode) in CardEmulator and decodes Octopus + FeliCa Lite-S MC', async () => {
    const { CardEmulator } = await import('../js/emulator.js');
    const { decodeOctopusBalanceBlock, decodeFelicaLiteSMcBlock } = await import('../js/labs_strange.js');
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(null));
    const emu = new CardEmulator(drv);
    emu.felicaIdm = parseHex('01FE112233445566');
    emu.ndefBytes = encodeRecords([{ kind: 'text', lang: 'en', text: 'FeliCaType3' }]);
    emu.writable = true;

    // 1. Request System Code (0x0C) -> 0x12FC
    const rsc = emu.handleFelicaCommand(concatBytes(new Uint8Array([0x0C]), emu.felicaIdm));
    assert.equal(rsc[1], 0x0D);
    assert.equal(fmtHexCompact(rsc.slice(11, 13)), '12FC');

    // 2. Check (0x06) Block 0 (Attribute Info Block) + Block 1 (NDEF data)
    const chkCmd = concatBytes(new Uint8Array([0x06]), emu.felicaIdm, new Uint8Array([0x01, 0x0B, 0x00, 0x02, 0x80, 0x00, 0x80, 0x01]));
    const chkResp = emu.handleFelicaCommand(chkCmd);
    assert.equal(chkResp[1], 0x07);
    assert.equal(chkResp[10], 0x00); // SF1
    assert.equal(chkResp[12], 0x02); // 2 blocks
    const aib = chkResp.slice(13, 29);
    assert.equal(aib[0], 0x10); // Mapping v1.0
    const ln = (aib[11] << 16) | (aib[12] << 8) | aib[13];
    assert.equal(ln, emu.ndefBytes.length);

    // 3. Writable Update (0x08) updates NDEF block 1 + AIB length
    const newNdef = encodeRecords([{ kind: 'text', lang: 'en', text: 'Updated!' }]);
    const newAib = new Uint8Array(16);
    newAib[13] = newNdef.length;
    const newBlk1 = new Uint8Array(16);
    newBlk1.set(newNdef.slice(0, 16));
    const updCmd = concatBytes(new Uint8Array([0x08]), emu.felicaIdm, new Uint8Array([0x01, 0x09, 0x00, 0x02, 0x80, 0x00, 0x80, 0x01]), newAib, newBlk1);
    const updResp = emu.handleFelicaCommand(updCmd);
    assert.equal(updResp[1], 0x09);
    assert.equal(updResp[10], 0x00);
    assert.equal(decodeRecords(emu.ndefBytes)[0].text, 'Updated!');

    // 4. Hong Kong Octopus balance block + FeliCa Lite-S MC block decoder
    const octBlk = new Uint8Array(16);
    new DataView(octBlk.buffer).setUint32(0, 1850, false); // (1850 - 350) / 10 = 150.0 HKD
    assert.equal(decodeOctopusBalanceBlock(octBlk).balanceHkd, 150.0);
    const mcBlk = parseHex('FF FF 01 01 00 00 00 00 00 00 00 00 00 00 00 00');
    const mc = decodeFelicaLiteSMcBlock(mcBlk);
    assert.equal(mc.ndefEnabled, true);
    assert.equal(mc.mcLocked, false);
    assert.equal(mc.ckWriteLocked, true);
    await drv.disconnect();
  });

  it('supports DESFire full provisioning (Format/CreateApp/DeleteApp/Std/Value/Record), NTAG 424 SetConfiguration & SDMEncFileData, and ISO 14443-4 PPS (InPSL)', async () => {
    const df = await import('../js/desfire.js');
    const { PN532Driver, parsePn532Frame } = await import('../js/pn532.js');

    // 1. NTAG 424 DNA SDMEncFileData encrypt/decrypt round-trip (NXP AN12196 §4.3.3)
    const uid7 = parseHex('04112233445566');
    const sdmKey = parseHex('00112233445566778899AABBCCDDEEFF');
    const secretPlain = new TextEncoder().encode('FIELD532_SECRET!'); // 16 bytes
    const enc = df.encryptNtag424SdmFileData({ uidBytes: uid7, counter: 42, sdmFileReadKeyBytes: sdmKey, plainBytes: secretPlain });
    assert.equal(enc.encBytes.length, 16);
    const dec = df.decryptNtag424SdmFileData({ uidBytes: uid7, counter: 42, sdmFileReadKeyBytes: sdmKey, encHex: enc.encHex });
    assert.equal(dec.text, 'FIELD532_SECRET!');

    // 2. DESFire provisioning commands + InPSL 424 kbps negotiation
    const seenCmds = [];
    let seenPsl = null;
    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === 0x4E) { // InPSL
        seenPsl = p.payload.slice(1);
        t._enqueue(cmd, new Uint8Array([0x00]));
        return;
      }
      if (cmd === 0x40) { // InDataExchange -> ISO-wrapped DESFire (90 <ins> 00 00 ...)
        const ins = p.payload[3];
        seenCmds.push(ins);
        t._enqueue(cmd, new Uint8Array([0x00, 0x91, 0x00]));
        return;
      }
      return origW(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);

    // Negotiate 424 kbps from ATS TA1 = 0x33 (supports 212 & 424 both directions)
    const pps = await drv.negotiateHighSpeedIso14443A(1, parseHex('05 78 33 70 02'), { maxKbps: 424 });
    assert.equal(pps.negotiated, true);
    assert.equal(pps.kbps, 424);
    assert.equal(fmtHexCompact(seenPsl), '010202');

    await df.desfireFormatPicc(drv, 1);
    await df.desfireCreateApplication(drv, 1, { aidHex: 'F53201' });
    await df.desfireCreateStdDataFile(drv, 1, { aidHex: 'F53201', fileId: 0, fileSize: 128 });
    await df.desfireCreateValueFile(drv, 1, { aidHex: 'F53201', fileId: 1, lowerLimit: 0, upperLimit: 5000, initialValue: 100 });
    await df.desfireCreateLinearRecordFile(drv, 1, { aidHex: 'F53201', fileId: 2, recordSize: 16, maxRecords: 8 });
    await df.desfireDeleteApplication(drv, 1, 'F53201');
    assert.ok(seenCmds.includes(0xFC));
    assert.ok(seenCmds.includes(0xCA));
    assert.ok(seenCmds.includes(0xCD));
    assert.ok(seenCmds.includes(0xCC));
    assert.ok(seenCmds.includes(0xC1));
    assert.ok(seenCmds.includes(0xDA));
    await drv.disconnect();
  });

  it('runs MIFARE Plus SL0 WritePerso/CommitPerso & SL3 AES-128 FirstAuth/Read/Write end-to-end', async () => {
    const sc = await import('../js/security_cards.js');
    const ce = await import('../js/crypto_extra.js');
    const { PN532Driver, parsePn532Frame } = await import('../js/pn532.js');

    const aesKey = parseHex('00112233445566778899AABBCCDDEEFF');
    const rndB = parseHex('102030405060708090A0B0C0D0E0F001');
    const rndA = parseHex('A1B2C3D4E5F60718293A4B5C6D7E8F90');
    const ti = parseHex('DEADBEEF');
    const sl3Block4 = parseHex('54657374204D465020534C3320426C6B');
    let writtenEnc = null;

    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      if (p.payload[0] === 0x40) {
        const apdu = p.payload.slice(2);
        const ins = apdu[0];
        if (ins === 0xA8 || ins === 0xAA) {
          t._enqueue(0x40, new Uint8Array([0x00, 0x90]));
          return;
        }
        if (ins === 0x70) {
          const encRndB = ce.aes128CbcEncrypt(rndB, aesKey, new Uint8Array(16));
          t._enqueue(0x40, concatBytes(new Uint8Array([0x00, 0x90]), encRndB));
          return;
        }
        if (ins === 0x72) {
          const decAB = ce.aes128CbcDecrypt(apdu.slice(1, 33), aesKey, new Uint8Array(16));
          const gotRndA = decAB.slice(0, 16);
          const rndAPrime = concatBytes(gotRndA.slice(1), gotRndA.slice(0, 1));
          const respPlain = concatBytes(ti, rndAPrime, parseHex('010203040506'), new Uint8Array(6));
          const encResp = ce.aes128CbcEncrypt(respPlain, aesKey, new Uint8Array(16));
          t._enqueue(0x40, concatBytes(new Uint8Array([0x00, 0x90]), encResp));
          return;
        }
        if (ins === 0x31) {
          t._enqueue(0x40, concatBytes(new Uint8Array([0x00, 0x90]), sl3Block4, new Uint8Array(8)));
          return;
        }
        if (ins === 0xA1) {
          writtenEnc = apdu.slice(3, 19);
          t._enqueue(0x40, concatBytes(new Uint8Array([0x00, 0x90]), new Uint8Array(8)));
          return;
        }
      }
      return origW(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);

    assert.equal((await sc.mifarePlusSl0WritePerso(drv, 1, 0x4000, fmtHexCompact(aesKey))).ok, true);
    assert.equal((await sc.mifarePlusSl0CommitPerso(drv, 1)).ok, true);

    const sess = await sc.mifarePlusSl3FirstAuth(drv, 1, { keyBlock: 0x4000, keyHex: fmtHexCompact(aesKey), rndAOverride: rndA });
    assert.equal(sess.authenticated, true);
    assert.equal(sess.tiHex, 'DEADBEEF');

    const rd = await sc.mifarePlusSl3ReadBlock(drv, 1, sess, 4, 1);
    assert.equal(fmtHexCompact(rd.data), fmtHexCompact(sl3Block4));
    assert.equal(sess.rCtr, 1);

    const wr = await sc.mifarePlusSl3WriteBlock(drv, 1, sess, 4, '00112233445566778899AABBCCDDEEFF');
    assert.equal(wr.ok, true);
    assert.equal(sess.wCtr, 1);
    assert.equal(writtenEnc.length, 16);
    await drv.disconnect();
  });

  it('wraps/unwraps ICAO 9303 ePassport BAC Secure Messaging, parses DG1 MRZ & DG2 Portrait, and decodes Calypso SFI + Clipper DESFire', async () => {
    const sc = await import('../js/security_cards.js');
    const { des3CbcEncrypt, desRetailMac } = await import('../js/des3.js');

    // 1. BAC Secure Messaging wrap + unwrap round-trip with SSC increment & Retail MAC verification
    const ksEnc = parseHex('0123456789ABCDEF0123456789ABCDEF');
    const ksMac = parseHex('FEDCBA9876543210FEDCBA9876543210');
    const sess = { ksEnc, ksMac, ssc: parseHex('0000000000000001') };
    const wrapped = sc.wrapBacSecureApdu(parseHex('00A4020C020101'), sess);
    assert.equal(wrapped[0], 0x0C);
    assert.equal(sess.sscHex, '0000000000000002');

    // Build a valid SM response carrying plaintext DG1 TLV
    const mrzStr = 'P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<L898902C36UTO7408122F1204159ZE184226B<<<<<10';
    const mrzBytes = new TextEncoder().encode(mrzStr);
    const dg1Tlv = concatBytes(new Uint8Array([0x61, mrzBytes.length + 3, 0x5F, 0x1F, mrzBytes.length]), mrzBytes);
    const padLen = 8 - (dg1Tlv.length % 8);
    const padded = new Uint8Array(dg1Tlv.length + padLen);
    padded.set(dg1Tlv);
    padded[dg1Tlv.length] = 0x80;
    const encDg1 = des3CbcEncrypt(padded, ksEnc, new Uint8Array(8));
    const do87 = concatBytes(new Uint8Array([0x87, encDg1.length + 1, 0x01]), encDg1);
    const do99 = new Uint8Array([0x99, 0x02, 0x90, 0x00]);
    const nextSsc = sc.incrementBacSsc(sess.ssc);
    const macIn = concatBytes(nextSsc, do87, do99);
    const macPadLen = 8 - (macIn.length % 8);
    const macPadded = new Uint8Array(macIn.length + macPadLen);
    macPadded.set(macIn);
    macPadded[macIn.length] = 0x80;
    const do8e = concatBytes(new Uint8Array([0x8E, 0x08]), desRetailMac(macPadded, ksMac));
    const smResp = concatBytes(do87, do99, do8e, new Uint8Array([0x90, 0x00]));

    const unwrapped = sc.unwrapBacSecureResponse(smResp, sess);
    assert.equal(unwrapped.ok, true);
    assert.equal(unwrapped.macVerified, true);
    const parsedMrz = sc.parseEPassportDg1Mrz(unwrapped.data);
    assert.equal(parsedMrz.format, 'TD3');
    assert.equal(parsedMrz.issuingState, 'UTO');
    assert.equal(parsedMrz.surname, 'ERIKSSON');
    assert.equal(parsedMrz.givenNames, 'ANNA MARIA');
    assert.equal(parsedMrz.docNumber, 'L898902C3');

    // 2. DG2 Portrait extraction (JPEG & JP2)
    const dg2Jpeg = concatBytes(new Uint8Array([0x75, 0x20, 0x00, 0x00]), parseHex('FFD8FFE000104A464946'));
    const img = sc.extractEPassportDg2Portrait(dg2Jpeg);
    assert.equal(img.format, 'JPEG');
    assert.equal(img.offset, 4);

    // 3. Calypso SFI 0x07/0x08/0x09 & Clipper DESFire decoders
    const env = sc.decodeCalypsoEnvironmentRecord(parseHex('04 25 00 10 02 10 00 00'));
    assert.ok(env && env.countryCodeHex);
    const ev = sc.decodeCalypsoEventRecord(parseHex('28 00 84 60 00 42 00 00'));
    assert.ok(ev && ev.date.startsWith('20'));
    const ctr = sc.decodeCalypsoContractRecord(parseHex('05 00 10 28 00 29 00 00'));
    assert.equal(ctr.provider, 5);

    const clipF8 = parseHex('00 4A 81 7C 80 00 00 00'); // Serial 1250000000
    const clipF2 = new Uint8Array(32);
    new DataView(clipF2.buffer).setUint16(12, 17, false);
    new DataView(clipF2.buffer).setInt16(18, 2450, false); // $24.50
    const clip = sc.decodeClipperCardData(clipF8, clipF2);
    assert.equal(clip.serialNumber, 1250000000);
    assert.equal(clip.balanceUsd, 24.5);
    assert.equal(clip.txCounter, 17);
  });
});

describe('Suite 50: Stateful Virtual FIDO2/U2F P-256 Key, Lab #28 MIFARE Classic Weak-PRNG Audit & Python Bridge ACR122U/USB-UART Hardware Support', () => {
  it('emulates a stateful WebCrypto ECDSA P-256 FIDO2/U2F security key (SELECT, VERSION, REGISTER, AUTHENTICATE & monotonic counter)', async () => {
    const { VirtualFido2KeyEmulator } = await import('../js/emulator.js');
    const drv = new PN532Driver();
    await drv.connect(new MockPN532Transport(null));
    const fido = new VirtualFido2KeyEmulator(drv);

    const st = await fido.selfTestRegisterAndAuth();
    assert.equal(st.selectOk, true);
    assert.equal(st.registerOk, true);
    assert.equal(st.authOk, true);
    assert.equal(st.counter, 1);
    assert.equal(fido.credentials.size, 1);

    // Check-only authenticate (P1=0x07) returns 69 85 (user presence required) for known handle, 6A 80 for unknown
    const kh = parseHex(st.keyHandleHex);
    const dummy64 = new Uint8Array(64);
    const chkKnown = await fido.handleApdu(concatBytes(new Uint8Array([0x00, 0x02, 0x07, 0x00, 65 + kh.length]), dummy64, new Uint8Array([kh.length]), kh));
    assert.equal(fmtHexCompact(chkKnown), '6985');
    const chkUnknown = await fido.handleApdu(concatBytes(new Uint8Array([0x00, 0x02, 0x07, 0x00, 65 + 4]), dummy64, new Uint8Array([4, 1, 2, 3, 4])));
    assert.equal(fmtHexCompact(chkUnknown), '6A80');

    // Second real auth increments counter to 2
    const auth2 = await fido.handleApdu(concatBytes(new Uint8Array([0x00, 0x02, 0x03, 0x00, 65 + kh.length]), dummy64, new Uint8Array([kh.length]), kh));
    const ctr2 = ((auth2[1] << 24) | (auth2[2] << 16) | (auth2[3] << 8) | auth2[4]) >>> 0;
    assert.equal(ctr2, 2);
    await drv.disconnect();
  });

  it('classifies Static Nonce (FM11RF08S), Repeated Nonce, Weak LFSR PRNG, and Hardened PRNG in Lab #28 MIFARE Classic Posture Audit', async () => {
    const { classifyMifareNonces, crypto1PrngSuccessor } = await import('../js/ciuhacks.js');

    const stat = classifyMifareNonces(['01200145', '01200145', '01200145', '01200145']);
    assert.equal(stat.verdict, 'static_nonce');
    assert.equal(stat.severity, 'critical');

    const rep = classifyMifareNonces(['AABBCCDD', '11223344', 'AABBCCDD', '55667788']);
    assert.equal(rep.verdict, 'repeated_nonce');
    assert.equal(rep.severity, 'high');

    const nt0 = 0x12345678;
    const nt1 = crypto1PrngSuccessor(nt0, 12);
    const weak = classifyMifareNonces([
      nt0.toString(16).padStart(8, '0'),
      nt1.toString(16).padStart(8, '0'),
      'DEADBEEF',
      'CAFEBABE',
    ]);
    assert.equal(weak.verdict, 'weak_prng');
    assert.equal(weak.severity, 'medium');

    const hard = classifyMifareNonces(['A1B2C3D4', '9F8E7D6C', '13579BDF', '2468ACE0']);
    assert.equal(hard.verdict, 'hardened_prng');
    assert.equal(hard.severity, 'ok');
  });

  it('verifies pn532_bridge.py hardware profiles (CP210x/FTDI/PL2303/CH340E/CH343P/ACR122U) and HSU <-> ACR122U frame translation', async () => {
    const { execFileSync } = await import('node:child_process');
    const out = execFileSync('python3', ['-c', `
import json, sys, types
if 'serial' not in sys.modules:
    try: import serial
    except ImportError:
        s = types.ModuleType('serial'); st = types.ModuleType('serial.tools'); slp = types.ModuleType('serial.tools.list_ports')
        slp.comports = lambda: []; s.Serial = object; s.tools = st; st.list_ports = slp
        sys.modules['serial'] = s; sys.modules['serial.tools'] = st; sys.modules['serial.tools.list_ports'] = slp
import pn532_bridge as b
profs = {k: b.identify_usb_hardware(v[0], v[1])['id'] for k, v in {
  'nulllab': ('1a86', '55d3'), 'teyleten': ('1a86', '7523'), 'cp2102': ('10c4', 'ea60'),
  'ftdi': ('0403', '6001'), 'pl2303': ('067b', '2303'), 'acr122u': ('072f', '2200')
}.items()}
hsu_cmd = bytes.fromhex('0000FF02FED4022A00')
payload = b.extract_pn532_hsu_payload(hsu_cmd)
wrapped = b.wrap_acr122u_response_as_hsu(bytes.fromhex('D503320106079000'))
print(json.dumps({'profs': profs, 'payload': payload.hex().upper(), 'wrapped': wrapped.hex().upper()}))
`], { cwd: new URL('..', import.meta.url).pathname, encoding: 'utf8' });
    const res = JSON.parse(out.trim());
    assert.equal(res.profs.nulllab, 'nulllab_ch343p');
    assert.equal(res.profs.teyleten, 'teyleten_ch340e');
    assert.equal(res.profs.cp2102, 'silabs_cp210x');
    assert.equal(res.profs.ftdi, 'ftdi_ft232');
    assert.equal(res.profs.pl2303, 'prolific_pl2303');
    assert.equal(res.profs.acr122u, 'acr122u_ccid');
    assert.equal(res.payload, '02');
    assert.ok(res.wrapped.startsWith('0000FF00FF000000FF06FAD50332010607'));
  });

  it('verifies detectBoardProfile, WebUSB baud/signal control transfers (CP210x/FTDI/PL2303/ACR122U) & multi-packet FTDI/CCID RX reassembly', async () => {
    const tr = await import('../js/transports.js');
    const c = await import('../js/constants.js');

    // 1. Hardware VID:PID detection across all newly added bridges
    assert.equal(c.detectBoardProfile({ vid: '067b', pid: '2303' }).id, 'prolific_pl2303');
    assert.equal(c.detectBoardProfile({ vid: '067b', pid: '23a3' }).id, 'prolific_pl2303');
    assert.equal(c.detectBoardProfile({ vid: '072f', pid: '2200' }).id, 'acr122u_ccid');
    assert.equal(c.detectBoardProfile({ vid: '072f', pid: '2214' }).id, 'acr122u_ccid');
    assert.equal(c.detectBoardProfile({ vid: '0403', pid: '6014' }).id, 'ftdi_ft232');
    assert.equal(c.detectBoardProfile({ vid: '10c4', pid: 'ea71' }).id, 'silabs_cp210x');

    // 2. Multi-chunk (2x 64B) FTDI modem-status prefix stripping
    const p1 = concatBytes(new Uint8Array([0x01, 0x60]), new Uint8Array(62).fill(0xAA));
    const p2 = concatBytes(new Uint8Array([0x01, 0x60]), new Uint8Array([0xBB, 0xCC, 0xDD]));
    const cleanFtdi = tr.stripFtdiStatusPackets(concatBytes(p1, p2), 64);
    assert.equal(cleanFtdi.length, 65);
    assert.equal(cleanFtdi[0], 0xAA);
    assert.equal(cleanFtdi[61], 0xAA);
    assert.equal(cleanFtdi[62], 0xBB);
    assert.equal(cleanFtdi[64], 0xDD);

    // 3. CP210x setBaudRate (0x1E) + setSignals (0x07) control transfers
    const cpCtrls = [];
    const mockCp = {
      vendorId: 0x10C4, productId: 0xEA60, manufacturerName: 'SiLabs', productName: 'CP2102N',
      configuration: { interfaces: [{ interfaceNumber: 0, alternate: { interfaceClass: 0xFF, endpoints: [{ type: 'bulk', direction: 'in', endpointNumber: 1, packetSize: 64 }, { type: 'bulk', direction: 'out', endpointNumber: 2, packetSize: 64 }] } }] },
      async open() {}, async selectConfiguration() {}, async claimInterface() {}, async releaseInterface() {}, async close() {},
      async controlTransferOut(setup, data) { cpCtrls.push({ req: setup.request, val: setup.value, data }); return { status: 'ok' }; },
      async controlTransferIn(_s, len) { return { status: 'ok', data: new DataView(new Uint8Array(len).buffer) }; },
      async transferOut() { return { status: 'ok' }; },
      async transferIn() { return new Promise(() => {}); },
    };
    const usbCp = new tr.WebUsbTransport();
    await usbCp.open({ baudrate: 115200, device: mockCp, settleMs: 0 });
    await usbCp.setBaudRate(460800);
    await usbCp.setSignals({ dataTerminalReady: true, requestToSend: false });
    assert.ok(cpCtrls.some((x) => x.req === 0x1E && x.data && new DataView(x.data.buffer).getUint32(0, true) === 460800));
    assert.ok(cpCtrls.some((x) => x.req === 0x07 && x.val === 0x0301));
    await usbCp.close();

    // 4. FTDI setBaudRate (0x03) + setSignals (0x01) control transfers
    const ftdiCtrls = [];
    const mockFtdi = {
      ...mockCp, vendorId: 0x0403, productId: 0x6001, productName: 'FT232R',
      async controlTransferOut(setup, data) { ftdiCtrls.push({ req: setup.request, val: setup.value, idx: setup.index, data }); return { status: 'ok' }; },
    };
    const usbFtdi = new tr.WebUsbTransport();
    await usbFtdi.open({ baudrate: 115200, device: mockFtdi, settleMs: 0 });
    await usbFtdi.setBaudRate(921600);
    await usbFtdi.setSignals({ dataTerminalReady: false, requestToSend: true });
    assert.ok(ftdiCtrls.some((x) => x.req === 0x03));
    assert.ok(ftdiCtrls.some((x) => x.req === 0x01 && x.val === 0x0302));
    await usbFtdi.close();
  });

  it('reads live FeliCa Lite-S system blocks (0x80..0x88), Octopus 0x0117 transit fallback & rejects read-only FeliCa Update (0xFF 0xA6)', async () => {
    const { readFelicaLiteSSystemBlocks, readFeliCaTransitHistory } = await import('../js/labs_strange.js');
    const { CardEmulator } = await import('../js/emulator.js');
    const { PN532Driver, parsePn532Frame } = await import('../js/pn532.js');

    const idm = parseHex('0114AA2233445566');
    const pmm = parseHex('00F0000000000000');
    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === 0x4A && p.payload[2] === 0x01) { // InListPassiveTarget FeliCa
        const resp = concatBytes(new Uint8Array([0x01, 0x01, 0x14, 0x01]), idm, pmm, new Uint8Array([0x88, 0xB4]));
        t._enqueue(cmd, resp);
        return;
      }
      if (cmd === 0x40) { // InDataExchange FeliCa Check
        const fc = p.payload.slice(2);
        const svcLo = fc[11], svcHi = fc[12];
        const blkAddr = fc[15];
        if (svcLo === 0x0B && svcHi === 0x00) { // Lite-S System Block read
          const b16 = new Uint8Array(16);
          if (blkAddr === 0x86) { b16[0] = 0x03; b16[1] = 0x00; } // CKV = 3
          if (blkAddr === 0x88) { b16[0] = 0xFF; b16[1] = 0x00; b16[2] = 0x01; b16[3] = 0x01; } // MC: NDEF enabled
          const resp = concatBytes(new Uint8Array([0x00, 0x1D, 0x07]), idm, new Uint8Array([0x00, 0x00, 0x01]), b16);
          t._enqueue(cmd, resp);
          return;
        }
        if (svcLo === 0x17 && svcHi === 0x01) { // Hong Kong Octopus 0x0117
          const b16 = new Uint8Array(16);
          new DataView(b16.buffer).setUint32(0, 1230, false); // (1230 - 350) / 10 = 88.0 HKD
          const resp = concatBytes(new Uint8Array([0x00, 0x1D, 0x07]), idm, new Uint8Array([0x00, 0x00, 0x01]), b16);
          t._enqueue(cmd, resp);
          return;
        }
        t._enqueue(cmd, new Uint8Array([0x00, 0x0C, 0x07, ...idm, 0xFF, 0xA1]));
        return;
      }
      return origW(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);

    const liteS = await readFelicaLiteSSystemBlocks(drv);
    assert.equal(liteS.ckv, 3);
    assert.equal(liteS.mc.ndefEnabled, true);
    assert.equal(liteS.blocks.length, 8);

    const transit = await readFeliCaTransitHistory(drv, 2);
    assert.equal(transit.latestBalanceHkd, 88.0);

    // Read-only CardEmulator rejects FeliCa Update (0x08) with 0xFF 0xA6
    const emu = new CardEmulator(drv);
    emu.felicaIdm = idm;
    emu.writable = false;
    const rej = emu.handleFelicaCommand(concatBytes(new Uint8Array([0x08]), idm, new Uint8Array([0x01, 0x09, 0x00, 0x01, 0x80, 0x01]), new Uint8Array(16)));
    assert.equal(rej[1], 0x09);
    assert.equal(rej[10], 0xFF);
    assert.equal(rej[11], 0xA6);
    await drv.disconnect();
  });

  it('executes live ntag424SetConfiguration (0x5C) and live readEPassportDg1Mrz over BAC Secure Messaging', async () => {
    const df = await import('../js/desfire.js');
    const sc = await import('../js/security_cards.js');
    const ce = await import('../js/crypto_extra.js');
    const { des3CbcEncrypt, desRetailMac } = await import('../js/des3.js');
    const { PN532Driver, parsePn532Frame } = await import('../js/pn532.js');

    // 1. Live ntag424SetConfiguration (0x5C) with EV2 MAC verification
    const ev2Session = {
      ti: parseHex('11223344'),
      cmdCtr: 0,
      sesAuthEncKey: parseHex('00112233445566778899AABBCCDDEEFF'),
      sesAuthMacKey: parseHex('FFEEDDCCBBAA99887766554433221100'),
    };
    let seen5C = false;
    const t1 = new MockPN532Transport(null);
    const origW1 = t1.write.bind(t1);
    t1.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW1(bytes); }
      if (p.payload[0] === 0x40 && p.payload[3] === 0x5C) {
        seen5C = true;
        // Compute valid EV2 response MAC for ctr=1, SW=00
        const macIn = concatBytes(new Uint8Array([0x00, 0x01, 0x00]), ev2Session.ti);
        const rMac = df.truncateEv2Mac(ce.aes128Cmac(ev2Session.sesAuthMacKey, macIn));
        t1._enqueue(0x40, concatBytes(new Uint8Array([0x00]), rMac, new Uint8Array([0x91, 0x00])));
        return;
      }
      return origW1(bytes);
    };
    const drv1 = new PN532Driver();
    await drv1.connect(t1);
    const cfgRes = await df.ntag424SetConfiguration(drv1, 1, { session: ev2Session, option: 0x00, configBytes: new Uint8Array([0x02]) });
    assert.equal(seen5C, true);
    assert.equal(cfgRes.ok, true);
    await drv1.disconnect();

    // 2. Live readEPassportDg1Mrz over BAC Secure Messaging (SELECT 0101 + READ BINARY)
    const ksEnc = parseHex('0123456789ABCDEF0123456789ABCDEF');
    const ksMac = parseHex('FEDCBA9876543210FEDCBA9876543210');
    const bacSess = { ksEnc, ksMac, ssc: parseHex('0000000000000001') };
    let cardSsc = parseHex('0000000000000001');
    const buildSmResp = (plainData = new Uint8Array(0)) => {
      cardSsc = sc.incrementBacSsc(cardSsc); // cmd SSC
      cardSsc = sc.incrementBacSsc(cardSsc); // resp SSC
      let do87 = new Uint8Array(0);
      if (plainData.length) {
        const padLen = 8 - (plainData.length % 8);
        const pad = new Uint8Array(plainData.length + padLen);
        pad.set(plainData); pad[plainData.length] = 0x80;
        const enc = des3CbcEncrypt(pad, ksEnc, new Uint8Array(8));
        do87 = concatBytes(new Uint8Array([0x87, enc.length + 1, 0x01]), enc);
      }
      const do99 = new Uint8Array([0x99, 0x02, 0x90, 0x00]);
      const mIn = concatBytes(cardSsc, do87, do99);
      const mPadLen = 8 - (mIn.length % 8);
      const mPad = new Uint8Array(mIn.length + mPadLen);
      mPad.set(mIn); mPad[mIn.length] = 0x80;
      const do8e = concatBytes(new Uint8Array([0x8E, 0x08]), desRetailMac(mPad, ksMac));
      return concatBytes(do87, do99, do8e, new Uint8Array([0x90, 0x00]));
    };
    const mrzStr = 'P<USAFIELD<<TESTER<<<<<<<<<<<<<<<<<<<<<<<<<<1234567890USA8501011M3501011<<<<<<<<<<<<<<04';
    const mrzBytes = new TextEncoder().encode(mrzStr);
    const dg1Tlv = concatBytes(new Uint8Array([0x61, mrzBytes.length + 3, 0x5F, 0x1F, mrzBytes.length]), mrzBytes);

    let step = 0;
    const t2 = new MockPN532Transport(null);
    const origW2 = t2.write.bind(t2);
    t2.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW2(bytes); }
      if (p.payload[0] === 0x40) {
        step++;
        const resp = step === 1 ? buildSmResp() : buildSmResp(dg1Tlv);
        t2._enqueue(0x40, concatBytes(new Uint8Array([0x00]), resp));
        return;
      }
      return origW2(bytes);
    };
    const drv2 = new PN532Driver();
    await drv2.connect(t2);
    const dg1 = await sc.readEPassportDg1Mrz(drv2, 1, bacSess);
    assert.equal(dg1.macVerified, true);
    assert.equal(dg1.mrz.surname, 'FIELD');
    assert.equal(dg1.mrz.givenNames, 'TESTER');
    assert.equal(dg1.mrz.issuingState, 'USA');
    await drv2.disconnect();
  });

  it('runs live auditMifareClassicPrng against a mock FM11RF08S static-nonce card and tests VirtualFido2KeyEmulator U2F_VERSION & clearCredentials', async () => {
    const { auditMifareClassicPrng } = await import('../js/ciuhacks.js');
    const { VirtualFido2KeyEmulator } = await import('../js/emulator.js');
    const { PN532Driver, parsePn532Frame } = await import('../js/pn532.js');

    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      if (p.payload[0] === 0x42) { // InCommunicateThru
        const raw = p.payload.slice(1);
        if (raw.length === 1 && (raw[0] === 0x52 || raw[0] === 0x26)) {
          t._enqueue(0x42, new Uint8Array([0x00, 0x04, 0x00])); // ATQA
          return;
        }
        if (raw.length === 2 && raw[0] === 0x93 && raw[1] === 0x20) {
          t._enqueue(0x42, new Uint8Array([0x00, 0x11, 0x22, 0x33, 0x44, 0x11 ^ 0x22 ^ 0x33 ^ 0x44])); // UID + BCC
          return;
        }
        if (raw.length >= 7 && raw[0] === 0x93 && raw[1] === 0x70) {
          t._enqueue(0x42, new Uint8Array([0x00, 0x08])); // SAK = 0x08
          return;
        }
        if (raw.length === 2 && raw[0] === 0x60) {
          t._enqueue(0x42, parseHex('00 01 20 01 45')); // Static FM11RF08S nt = 01200145
          return;
        }
      }
      return origW(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);
    const audit = await auditMifareClassicPrng(drv, { samples: 4, block: 0 });
    assert.equal(audit.verdict, 'static_nonce');
    assert.equal(audit.severity, 'critical');
    assert.equal(audit.uidHex, '11223344');
    assert.equal(audit.nonces.length, 4);

    // VirtualFido2KeyEmulator U2F_VERSION (0x03) + clearCredentials()
    const fido = new VirtualFido2KeyEmulator(drv);
    const ver = await fido.handleApdu(parseHex('0003000000'));
    assert.equal(new TextDecoder().decode(ver.slice(0, -2)), 'U2F_V2');
    await fido.selfTestRegisterAndAuth();
    assert.equal(fido.credentials.size, 1);
    fido.clearCredentials();
    assert.equal(fido.credentials.size, 0);
    await drv.disconnect();
  });
});

describe('Suite 51: Deep Coverage Audit - Thru Drivers, NTAG 424/22x/UL-AES Provisioning, Smartcards, Gen4 GTU & Crypto Primitives', () => {
  it('validates thru_drivers.js CRC-16 (14443-A/B/Kovio), ST25TB/SR176/CTS/CryptoRF/Kovio binary parsers, CIU restore & OTP write guards', async () => {
    const td = await import('../js/thru_drivers.js');
    const { PN532Driver } = await import('../js/pn532.js');

    // 1. Official ISO 14443-A, ISO 14443-B & Kovio CRC-16 checks
    const crcA = td.computeIso14443ACrc16(parseHex('93700102030404'));
    assert.equal(crcA.length, 2);
    const crcB = td.computeIso14443BCrc16(parseHex('050000'));
    assert.equal(fmtHexCompact(crcB), '71FF'); // REQB 05 00 00 CRC_B = 71 FF (ISO 14443-3B)
    const crcK = td.computeKovioCrc16(new Uint8Array(14).fill(0x11));
    assert.equal(crcK.length, 2);

    // 2. ST25TB UID identification (LSB-first wire order & MSB Flipper order: 0x03=SRIX4K, 0x18=ST25TB512-AT)
    assert.ok(td.identifySt25tbFromUid(parseHex('44332211000302D0')).chip.includes('SRIX4K'));
    assert.ok(td.identifySt25tbFromUid(parseHex('D002180011223344')).chip.includes('ST25TB512'));

    // 3. Binary parsers: SR176 (32B), ASK CTS256B (32B), CryptoRF (512B), Kovio (16B)
    const srBuf = new Uint8Array(32);
    srBuf.set(parseHex('1122334455667788'), 0);
    const srTag = td.parseSr176Binary(srBuf, 'sr176.bin');
    assert.equal(srTag.family, 'sr176');
    assert.equal(td.exportSr176Binary(srTag).length, 32);

    const ctsBuf = new Uint8Array(32);
    ctsBuf.set(parseHex('AA BB CC DD'), 0);
    const ctsTag = td.parseAskCtsBinary(ctsBuf, 'cts.bin');
    assert.equal(ctsTag.family, 'cts');

    const crfBuf = new Uint8Array(256);
    crfBuf.set(parseHex('DE AD BE EF'), 0);
    const crfTag = td.parseCryptoRfBinary(crfBuf, 'cryptorf.bin');
    assert.equal(crfTag.family, 'cryptorf');

    const kovioBuf = td.buildKovioBarcodeBinary(parseHex('800102030405060708090A0B0C0D'));
    const kovioTag = td.parseKovioBarcodeBinary(kovioBuf, 'kovio.bin');
    assert.equal(kovioTag.family, 'kovio');

    // 4. withPn532TypeBThru & withPn532RawTypeAThru guaranteed CIU register restore even on throw
    const drv = new PN532Driver();
    const mockT = new MockPN532Transport(null);
    mockT.registers[0x6302] = 0x80;
    mockT.registers[0x6303] = 0x80;
    await drv.connect(mockT);
    await assert.rejects(
      () => td.withPn532TypeBThru(drv, async () => { throw new Error('boom'); }),
      /boom/,
    );
    assert.equal(mockT.registers[0x6302], 0x80, 'CIU_TxMode must be restored after error');
    assert.equal(mockT.registers[0x6303], 0x80, 'CIU_RxMode must be restored after error');

    // 5. OTP/System block write guard rejects Block 0 and Block 255 on ST25TB
    await assert.rejects(() => td.writeSt25tbBlock(drv, 0, '11223344'), /protected|system|OTP|reserved/i);
    await assert.rejects(() => td.writeSt25tbBlock(drv, 255, '11223344'), /protected|system|OTP|reserved/i);
    await drv.disconnect();
  });

  it('exercises full NTAG 424 DNA lifecycle against MockNTAG424DNA (EV2 Auth, Read/Write, ChangeKey, TagTamper, Provision & Disable SDM)', async () => {
    const df = await import('../js/desfire.js');
    const { PN532Driver, parsePn532Frame } = await import('../js/pn532.js');

    // 1. Padding & TagTamper status decoder
    const padded = df.isoPad16(new Uint8Array([0x01, 0x02, 0x03]));
    assert.equal(padded.length, 16);
    assert.equal(padded[3], 0x80);
    assert.equal(fmtHexCompact(df.isoUnpad16(padded)), '010203');
    assert.equal(df.decodeNtag424TtStatus(new Uint8Array([0x43, 0x43])).tampered, false);
    assert.equal(df.decodeNtag424TtStatus(new Uint8Array([0x4F, 0x4F])).tampered, true);

    // 2. Wire MockNTAG424DNA behind MockPN532Transport
    const dna = new df.MockNTAG424DNA(parseHex('04112233445566'), { tagTamper: true, ttPerm: 'C', ttCurr: 'C' });
    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === 0x4A) {
        const u = dna.uid;
        t._enqueue(cmd, concatBytes(new Uint8Array([0x01, 0x01, 0x03, 0x44, 0x20, u.length]), u));
        return;
      }
      if (cmd === 0x40) {
        const apdu = p.payload.slice(2);
        const ex = dna.exchange(apdu);
        const resp = ex && ex.data ? ex.data : ex;
        t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), resp));
        return;
      }
      return origW(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);

    // Select NDEF app, EV2 auth, Read/WriteData, GetFileSettings, GetCardUID, GetTTStatus
    await df.ntag424SelectNdefApp(drv, 1);
    const sess = await df.ntag424AuthEv2First(drv, 1, { keyNo: 0, keyHex: df.NTAG424_ZERO_KEY_HEX, selectApp: false });
    assert.equal(sess.authenticated, true);
    const uidRes = await df.ntag424GetCardUid(drv, 1, { session: sess });
    assert.equal(uidRes.uidCompact, '04112233445566');
    const ttRes = await df.ntag424GetTtStatus(drv, 1, { session: sess });
    assert.equal(ttRes.tampered, false);

    // Provision SUN -> extractSunFromUrl -> verifyNtag424SunUrl -> Disable SDM
    const prov = await df.provisionNtag424Sun(drv, 1, {
      urlTemplate: 'https://field532.test/t?p={PICC}&c={CMAC}',
      authKeyHex: df.NTAG424_ZERO_KEY_HEX,
      sdmMetaReadKeyHex: df.NTAG424_ZERO_KEY_HEX,
      sdmFileReadKeyHex: df.NTAG424_ZERO_KEY_HEX,
    });
    assert.equal(prov.ok, true);
    const fsAfter = await df.ntag424GetFileSettings(drv, 1, 0x02, { selectApp: false });
    assert.equal(fsAfter.sdmEnabled, true);

    // ChangeKey (Case 2: Key #1) using active EV2 session
    const ckRes = await df.ntag424ChangeKey(drv, 1, {
      keyNo: 1,
      oldKeyHex: df.NTAG424_ZERO_KEY_HEX,
      newKeyHex: '11223344556677889900AABBCCDDEEFF',
      keyVersion: 0x02,
      authKeyHex: df.NTAG424_ZERO_KEY_HEX,
    });
    assert.equal(ckRes.ok, true);

    const dis = await df.disableNtag424Sdm(drv, 1, { authKeyHex: df.NTAG424_ZERO_KEY_HEX });
    assert.equal(dis.ok, true);
    assert.equal(dis.verifiedFileSettings.sdmEnabled, false);
    await drv.disconnect();
  });

  it('covers NTAG 223/224 DNA & Ultralight AES helpers (isNtag22xChip, summarizeNtag22xConfig, summarizeUltralightAesConfig)', async () => {
    const n22 = await import('../js/ntag22x.js');
    const { NTAG_PROFILES } = await import('../js/constants.js');

    assert.equal(n22.isNtag22xChip('NTAG 224 DNA'), true);
    assert.equal(n22.isNtag22xChip('NTAG 223 DNA StatusDetect'), true);
    assert.equal(n22.isNtag22xChip('NTAG215'), false);

    const map224 = new Map();
    map224.set(57, parseHex('C0 00 06 FF')); // CFG0: MIRROR_CONF=3, MIRROR_PAGE=6, AUTH0=FF
    map224.set(58, parseHex('10 05 00 00')); // CFG1: NFC_CNT_EN=1
    const sum224 = n22.summarizeNtag22xConfig(NTAG_PROFILES['NTAG 224 DNA'], map224);
    assert.equal(sum224.auth0, 0x7F);
    assert.equal(sum224.mirrorPage, 6);

    const mapAes = new Map();
    mapAes.set(41, parseHex('00 00 00 04')); // AUTH0=4
    mapAes.set(42, parseHex('A0 05 00 00')); // PROT=1, CMAC_PROT=1
    const sumAes = n22.summarizeUltralightAesConfig(NTAG_PROFILES['MIFARE Ultralight AES'], mapAes);
    assert.equal(sumAes.auth0, 4);
    assert.equal(sumAes.protReadWrite, true);
    assert.equal(sumAes.cmacProt, true);
  });

  it('exercises live smartcard inspectors (CIPURSE R/W, Apple VAS, Google Smart Tap, CEPAS, T-money) & Gen4 GTU Magic Card ops', async () => {
    const sc = await import('../js/security_cards.js');
    const ciu = await import('../js/ciuhacks.js');
    const { PN532Driver, parsePn532Frame } = await import('../js/pn532.js');

    // 1. oddParity8, crypto1Filter & buildGen4Block0
    assert.equal(ciu.oddParity8(0x00), 1);
    assert.equal(ciu.oddParity8(0x01), 0);
    assert.equal(typeof ciu.crypto1Filter(0x123456), 'number');
    const b0 = ciu.buildGen4Block0('AABBCCDD', '08', '0400');
    assert.equal(b0.length, 16);
    assert.equal(b0[4], 0xAA ^ 0xBB ^ 0xCC ^ 0xDD);

    // 2. Gen4 GTU dump, write block & configure
    const seenCf = [];
    const t = new MockPN532Transport(null);
    const origW = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origW(bytes); }
      const cmd = p.payload[0];
      if (cmd === 0x4A) {
        t._enqueue(cmd, parseHex('01 01 0004 08 04 AABBCCDD'));
        return;
      }
      if (cmd === 0x40 || cmd === 0x42) {
        const body = cmd === 0x40 ? p.payload.slice(2) : p.payload.slice(1);
        if (body[0] === 0xCF) {
          seenCf.push(body[5]);
          if (body[5] === 0xCE) { // Gen4 Read Block
            t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), new Uint8Array(16).fill(0x5A)));
            return;
          }
          t._enqueue(cmd, new Uint8Array([0x00, 0x90, 0x00]));
          return;
        }
        // Smartcard SELECT / READ / UPDATE BINARY
        if (body[1] === 0xA4 || body[1] === 0xD6) {
          t._enqueue(cmd, new Uint8Array([0x00, 0x90, 0x00]));
          return;
        }
        if (body[1] === 0xB0) {
          t._enqueue(cmd, concatBytes(new Uint8Array([0x00]), new Uint8Array(16).fill(0x42), new Uint8Array([0x90, 0x00])));
          return;
        }
      }
      return origW(bytes);
    };
    const drv = new PN532Driver();
    await drv.connect(t);

    const dump4 = await ciu.readGen4MagicDump(drv, { passwordHex: '00000000', totalBlocks: 4 });
    assert.equal(dump4.length, 64);
    assert.equal((await ciu.writeGen4MagicBlock(drv, 4, '00112233445566778899AABBCCDDEEFF')).mode, 'gen4');
    assert.equal((await ciu.configureGen4Gtu(drv, { uidLength: 4, shadowMode: 1 })).uidLength, 4);
    assert.ok(seenCf.includes(0xCE) && seenCf.includes(0xCD) && seenCf.includes(0x6A) && seenCf.includes(0xFE));

    // 3. CIPURSE Read/Write file
    const cipRd = await sc.cipurseReadFile(drv, 1, '2FF7', 16);
    assert.equal(cipRd.data.length, 16);
    const cipWr = await sc.cipurseWriteFile(drv, 1, '0001', 0, 'DEADBEEF');
    assert.equal(cipWr.bytesWritten, 4);
    await drv.disconnect();
  });

  it('covers p2p_link.js (CRC32, AES+CMAC link crypto, DEP/LLCP/SNEP frames), amiibo_crypto.js & keypair_lab.js low-level primitives', async () => {
    const p2p = await import('../js/p2p_link.js');
    const ac = await import('../js/amiibo_crypto.js');
    const kp = await import('../js/keypair_lab.js');

    // 1. p2p_link.js CRC-32, encrypted link payload + tamper rejection, DEP/LLCP/SNEP round-trips
    assert.equal(p2p.crc32(new TextEncoder().encode('123456789')), 0xCBF43926);
    const linkKey = parseHex('00112233445566778899AABBCCDDEEFF');
    const encLink = p2p.encryptLinkPayloadWithKey(new TextEncoder().encode('AirGapPayload'), linkKey);
    const decLink = p2p.decryptLinkPayloadWithKey(encLink, linkKey);
    assert.equal(new TextDecoder().decode(decLink), 'AirGapPayload');
    const tampered = new Uint8Array(encLink);
    tampered[tampered.length - 1] ^= 0xFF;
    assert.throws(() => p2p.decryptLinkPayloadWithKey(tampered, linkKey), /CMAC|tamper|auth|integrity/i);

    const dep = p2p.encodeDepPacket(0x01, 2, new Uint8Array([0xCA, 0xFE]));
    const depDec = p2p.decodeDepPacket(dep);
    assert.equal(depDec.seq, 2);
    assert.equal(fmtHexCompact(depDec.payload), 'CAFE');

    const llcp = p2p.encodeLlcpPdu({ dsap: 4, ptype: 0x0C, ssap: 0x20, ns: 1, nr: 0, info: new Uint8Array([0x10, 0x02]) });
    const llcpDec = p2p.decodeLlcpPdu(llcp);
    assert.equal(llcpDec.dsap, 4);
    assert.equal(llcpDec.ssap, 0x20);
    assert.equal(llcpDec.ns, 1);

    const snep = p2p.encodeSnepFrame(0x02, parseHex('D101045402656E4869'));
    const snepDec = p2p.decodeSnepFrame(snep);
    assert.equal(snepDec.code, 0x02);
    assert.equal(snepDec.ndefBytes.length, 9);

    // 2. amiibo_crypto.js CTR symmetry, NTAG<->Internal layout round-trip & random NXP UID
    const ctrKey = parseHex('00112233445566778899AABBCCDDEEFF');
    const ctrIv = parseHex('11223344556677889900AABBCCDDEEFF');
    const msg = new TextEncoder().encode('AmiiboCTRTest12345');
    const ct = ac.aes128CtrCrypt(msg, ctrKey, ctrIv);
    assert.equal(new TextDecoder().decode(ac.aes128CtrCrypt(ct, ctrKey, ctrIv)), 'AmiiboCTRTest12345');

    const rndUid = ac.generateRandomNxpUid();
    assert.equal(rndUid.length, 7);
    assert.equal(rndUid[0], 0x04);

    const fake540 = new Uint8Array(540);
    fake540.set([rndUid[0], rndUid[1], rndUid[2], 0x88 ^ rndUid[0] ^ rndUid[1] ^ rndUid[2]], 0);
    fake540.set(rndUid.slice(3, 7), 4);
    fake540.set([rndUid[3] ^ rndUid[4] ^ rndUid[5] ^ rndUid[6], 0x48, 0x0F, 0xE0], 8);
    fake540.set([0xF1, 0x10, 0xFF, 0xEE], 12);
    assert.equal(ac.validateNtag215Header(fake540).valid, true);
    const back540 = ac.internalToNtag(ac.ntagToInternal(fake540));
    assert.equal(fmtHexCompact(back540.slice(0, 16)), fmtHexCompact(fake540.slice(0, 16)));

    // 3. keypair_lab.js Ed25519->X25519 Montgomery conversion, KeyID & SSH formatter
    const ed = await kp.generateKeypair('ed25519', 'audit@field532');
    const xPub = kp.ed25519PubToX25519Pub(ed.publicBytes);
    const xPriv = await kp.ed25519PrivToX25519Priv(ed.privateBytes);
    assert.equal(xPub.length, 32);
    assert.equal(xPriv.length, 32);
    const kidHex = await kp.computeKeyIdHex(ed.publicBytes);
    assert.equal(kidHex.length, 16);
    assert.ok(kp.formatPublicKeySsh('ed25519', ed.publicBytes, 'audit@field532').startsWith('ssh-ed25519 '));
  });

  it('validates filament_tags.js HKDF-SHA256 & all 6 filament parsers (Bambu, OpenSpool, OpenTag3D, Anycubic ACE, Creality CFS, OpenPrintTag)', async () => {
    const ft = await import('../js/filament_tags.js');

    assert.equal(ft.normalizeHexColor('#ff00aa'), '#FF00AA');
    const dk = ft.hkdfSha256(parseHex('01020304'), new Uint8Array(16), new TextEncoder().encode('RFID-A\0'), 32);
    assert.equal(dk.length, 32);

    // Round-trip OpenSpool & OpenTag3D NDEF records through their parsers
    const osRec = ft.encodeOpenSpoolNdefRecord({ material: 'PLA', colorHex: 'FF5500', brand: 'Field532', minTemp: 195, maxTemp: 220 });
    const osParsed = ft.parseOpenSpoolTag({ records: [osRec] });
    assert.equal(osParsed.material, 'PLA');

    const otRec = ft.encodeOpenTag3DNdefRecord({ material: 'PETG', colorHex: '00AAFF', brand: 'Field532' });
    const otParsed = ft.parseOpenTag3DTag({ records: [otRec] });
    assert.ok(otParsed && otParsed.material.includes('PETG'));

    // Anycubic ACE Pro, Creality CFS & OpenPrintTag round-trips
    const aceEnc = ft.encodeAnycubicAcePages({ material: 'PLA', colorHex: '112233', brand: 'Anycubic' });
    assert.equal(aceEnc.bytes.length, 540);
    const aceTag = importRawBinary(aceEnc.bytes, 'ace.bin');
    const aceParsed = ft.parseAnycubicAceTag(aceTag);
    assert.ok(aceParsed && aceParsed.material.includes('PLA'));

    const cfsEnc = ft.encodeCrealityCfsBlocks({ material: 'PLA', colorHex: 'FFFFFF', weightGrams: 1000 });
    assert.equal(cfsEnc.blocks.length, 3);
    const cfsParsed = ft.parseCrealityCfsTag({
      family: 'mifare_classic',
      sectors: [
        { sector: 0, authed: true, blocks: [] },
        { sector: 1, authed: true, blocks: cfsEnc.blocks.map((b) => ({ block: b.block, hex: fmtHex(b.data), is_trailer: false })) },
      ],
    });
    assert.ok(cfsParsed && cfsParsed.format === 'creality_cfs');

    const optParsed = ft.parseOpenPrintTag({
      records: [{ kind: 'mime', mime_type: 'application/vnd.openprinttag', payload: 'Prusament PLA Galaxy Black' }],
    });
    assert.ok(optParsed && optParsed.format === 'openprinttag');
  });

  it('pins target UID during MIFARE Classic HALT re-select so a 2nd stacked blank card never appears locked', async () => {
    const { concatBytes } = await import('../js/constants.js');
    const makeBlankMfc1k = (uidHex) => {
      const uid = parseHex(uidHex);
      const trailer = parseHex('FFFFFFFFFFFFFF078069FFFFFFFFFFFF');
      let authedSec = -1;
      return {
        uid,
        atqa: new Uint8Array([0x00, 0x04]),
        sak: 0x08,
        resetAuth() { authedSec = -1; },
        exchange(data) {
          const cmd = data[0];
          const blk = data[1];
          if (cmd === 0x60 || cmd === 0x61) {
            const keyHex = fmtHexCompact(data.slice(2, 8));
            const authUid = fmtHexCompact(data.slice(8, 12));
            if (keyHex === 'FFFFFFFFFFFF' && authUid === uidHex) {
              authedSec = Math.floor(blk / 4);
              return new Uint8Array([0x00]);
            }
            authedSec = -1;
            return new Uint8Array([0x14]); // MIFARE auth error
          }
          if (cmd === 0x30) {
            if (Math.floor(blk / 4) !== authedSec) return new Uint8Array([0x14]);
            if (blk % 4 === 3) return concatBytes(new Uint8Array([0x00]), trailer);
            const block = new Uint8Array(16);
            if (blk === 0) block.set(uid, 0);
            return concatBytes(new Uint8Array([0x00]), block);
          }
          return new Uint8Array([0x27]);
        },
      };
    };

    const cardA = makeBlankMfc1k('FAFDA1D0');
    const cardB = makeBlankMfc1k('DACE53C4');
    const cards = [cardA, cardB];
    let activeCard = null;
    const halted = new Set();

    const t = new MockPN532Transport(null);
    const origWrite = t.write.bind(t);
    t.write = async (bytes) => {
      let p;
      try { p = parsePn532Frame(bytes); } catch { return origWrite(bytes); }
      const cmd = p.payload[0];
      if (cmd === 0x32 && p.payload[1] === 0x01 && p.payload[2] === 0x00) {
        halted.clear();
        cards.forEach((c) => c.resetAuth());
        activeCard = null;
        t._enqueue(0x32, new Uint8Array(0));
        return;
      }
      if (cmd === 0x4A) {
        const maxTg = p.payload[1];
        const initUid = p.payload.slice(3);
        const awake = cards.filter((c) => !halted.has(fmtHexCompact(c.uid)));
        let chosen = [];
        if (initUid.length >= 4) {
          const want = fmtHexCompact(initUid.slice(0, 4));
          const hit = awake.find((c) => fmtHexCompact(c.uid) === want);
          if (hit) chosen = [hit];
        } else {
          chosen = awake.slice(0, maxTg);
        }
        activeCard = chosen.length ? chosen[chosen.length - 1] : null;
        const parts = [new Uint8Array([chosen.length])];
        chosen.forEach((c, idx) => {
          parts.push(new Uint8Array([idx + 1, c.atqa[0], c.atqa[1], c.sak, c.uid.length]), c.uid);
        });
        t._enqueue(0x4A, concatBytes(...parts));
        return;
      }
      if (cmd === 0x40) {
        if (!activeCard) {
          t._enqueue(0x40, new Uint8Array([0x01]));
          return;
        }
        const mCmd = p.payload[2];
        const resp = activeCard.exchange(p.payload.slice(2));
        if ((mCmd === 0x60 || mCmd === 0x61) && resp[0] !== 0x00) {
          halted.add(fmtHexCompact(activeCard.uid));
          activeCard = null;
        }
        t._enqueue(0x40, resp);
        return;
      }
      return origWrite(bytes);
    };

    const drv = new PN532Driver();
    await drv.connect(t);
    const svc = new TagManager(drv);
    const res = await svc.readTag({ targetUidCompact: 'DACE53C4', resetRf: true, timeoutMs: 2000 });
    assert.equal(res.uid_compact, 'DACE53C4');
    assert.equal(res.family, 'mifare_classic');
    assert.equal(res.locked, false);
    assert.equal(res.mifare.unlocked_sectors, 16);
    assert.equal(res.mifare.locked_sectors, 0);
    await drv.disconnect();
  });
});
