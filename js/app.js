// Field532 - Alpine.js Application Controller | Created by Adam Risi <ajrisi@gmail.com>

import {
  URI_PREFIXES, TERMINAL_PRESETS, COMMAND_NAMES,
  CMD_IN_DATA_EXCHANGE, CMD_IN_COMMUNICATE_THRU, CMD_TG_GET_DATA, CMD_TG_SET_DATA,
  CMD_IN_RELEASE, CMD_IN_DESELECT, CMD_IN_SELECT,
  BOARD_PROFILES, CIU_REGISTER_DOCS, lookupRegisterDoc, decodeDipSwitchI0I1,
  fmtHex, parseHex, errorName, sleep,
} from './constants.js';
import { InteractionLog } from './logger.js';
import { WebSerialTransport, WebUsbTransport, WEBUSB_DEVICE_FILTERS, PythonBridgeTransport, MockPN532Transport, MockNTAG215 } from './transports.js';
import { PN532Driver, buildPn532Frame, diagnoseConnectionFailure } from './pn532.js';
import { encodeRecords, wrapNdefTlv, getFactoryLockControlTlv, parseCustomLockControlTlv, decodeControlTlvValue, LOCK_CONTROL_TLV_PRESETS } from './ndef.js';
import {
  TagManager, exportTagJson, importTagJson, exportRawBinary, importRawBinary,
  canExportFlipperNfc, exportFlipperNfc, importFlipperNfc, importMctOrEml, importPicopass, exportPicopass,
  importProxmarkTrace, importDesfireDfc, parseFlipperAuxiliaryResource, buildSnepTagObject,
  diffTags, decodeValueBlock, detectAmiiboKeyFile, detectMultiTagBundle, summarizeMultiTagBundle, importBundleSlot,
} from './tags.js';
import { formatAimeAccessCode } from './gaming_forensics.js';
import { createKeyVault, KEY_VAULT_STORAGE_KEY } from './key_vault.js';
import { FILAMENT_PRESETS, CREALITY_CFS_MATERIALS, detectFilamentTag, encodeOpenSpoolNdefRecord, encodeOpenTag3DNdefRecord, encodeAnycubicAcePages, encodeCrealityCfsBlocks, encodeBambuTag, normalizeHexColor } from './filament_tags.js';

const keyVault = createKeyVault();
let activeBundleBytes = null;
import { CardEmulator, VirtualFido2KeyEmulator } from './emulator.js';
import { ReaderHoneypot, formatHoneypotReport } from './reader_honeypot.js';
import {
  describeType2Byte, describeMifareClassicByte, describeType2PageRole, describeMifareBlockRole,
  getActiveType2MirrorLayout, buildStructuredMemorySections, describeStructuredMemoryByte,
} from './memdocs.js';
import { renderMarkdown } from './markdown.js';
import { RECORD_DOCS, COMMON_FIELD_DOCS, TNF_DOCS, TAG_FAMILY_DOCS, CHIP_DOCS } from './ndefdocs.js';
import { APDU_PRESETS } from './iso7816.js';
import { ULTRALIGHT_C_DEFAULT_KEY } from './des3.js';
import { RF_GAIN_LEVELS, getRfGain, setRfGain, sendRawIso14443A, unlockGen1aMagic, writeMagicUid, readGen1aBackdoorDump, writeGen1aBlock, auditMifareClassicPrng } from './ciuhacks.js';
import { runPn532SelfTest, formatSelfTestReport } from './selftest.js';
import {
  DATA_BLOCK_ACCESS_PRESETS, TRAILER_ACCESS_PRESETS, buildSectorTrailer, parseKeyDictionary, parseMultiKeyDictionary,
  MIFARE_PUBLIC_KEY_LISTS, getBuiltInMifareKeyList, OTHER_CHIP_FACTORY_DEFAULTS, formatKeyListAsDic,
  MIFARE_TIER4_KEY_COUNT,
} from './mifare_tools.js';
import {
  verifyNtag424Sun, verifyNtag424SunUrl, buildNtag424SdmSettings, buildNtag424SunTemplate,
  generateNtag424SunTap, ntag424SetConfiguration, encryptNtag424SdmFileData, decryptNtag424SdmFileData, NTAG424_ZERO_KEY_HEX,
} from './desfire.js';
import {
  NTAG22X_ZERO_KEY_HEX, NTAG22X_CHIPS, isNtag22xChip,
  buildNtag22xSunTemplate, generateNtag22xSunTap, verifyNtag22xSunUrl,
} from './ntag22x.js';
import { deriveBacKeysFromMrz, authenticateEPassportBac } from './security_cards.js';
import { SEQUENCER_PRESETS, runProtocolSequence, NDEF_BOUNDARY_VECTORS, buildNdefBoundaryVector } from './sequencer.js';
import { runTimingProfiler, runRfShmooPlot, samplePerimeterStatus, exportPerimeterEvents } from './rf_profiler.js';
import {
  sampleExternalRfField, encodeMorse, transmitOokMorse, transmitOokData, receiveOokMessage,
  sweepAntennaImpedance, getCwConductance, setCwConductance,
  readNtagI2cSram, writeNtagI2cSram, triggerGpioRule, harvestCardEntropy,
  playGeigerClick, playTone, benchmarkRfCoupling, readTagTamperStatus, testWalletShielding,
} from './labs.js';
import {
  APPLE_ECP_PRESETS, buildAppleEcp2Frame, decodeAppleEcpFrame, sendAppleEcpFrame, sendEcpAndPollCycle,
  packStegoVault, unpackStegoVault, writeStegoVaultToTag, readStegoVaultFromTag,
  scanSmartcardAppletsAndForensics, readFeliCaTransitHistory,
  checkDualLaunchKey, HARMONIC_FREQUENCIES, RHYTHM_PATTERNS, transmitRhythmBeacon,
  normalizeHookUid, buildTagHookRequest, sortTagHooks, serializeHooksConfig, parseHooksConfig,
} from './labs_strange.js';
import { runDeepTagForensics, formatForensicsReport } from './forensics.js';
import {
  FIELD532_VERSION, buildPcapFromLogs, buildPcapFromRfTrace, buildSealedEvidenceBundle,
  verifySealedEvidenceBundle, analyzeBadgeFleet, runAirGapAudit,
} from './forensics_lab.js';
import { deriveDiversifiedMifareKey } from './crypto_extra.js';
import {
  sendFileOverDep, receiveFileOverDep,
  sendChatOverDep, receiveChatOverDep,
  benchmarkTwoUnitLink, respondTwoUnitPing,
  dockingPingStep, runDockingBeaconTarget,
  packFileBundle,
  buildLlcpSnepPutFrame, parseLlcpSnepCapture,
} from './p2p_link.js';
import {
  FM_HARMONIC_BANDS, buildRadioPacket, transmitHarmonicPacket, receiveHarmonicData,
} from './labs_radio.js';
import {
  F532_CARD_TYPE_LABELS, F532_ALG_LABELS,
  parseAnyKey, generateKeypair, formatPublicKeySsh,
  buildPrivateKeyCardRecord, unlockPrivateKeyCardRecord,
  buildPublicKeyCardRecord, parsePublicKeyCardRecord,
  buildSignedDataCardRecord, verifySignedDataCardRecord,
  buildKeySealedCardRecord, openKeySealedCardRecord,
  buildEncryptedDataCardRecord, decryptEncryptedDataCardRecord,
  verifyKeypairMatch, packHiddenF532Crypto, extractF532CryptoRecordsFromTag,
} from './keypair_lab.js';

const PROFILES_KEY = 'field532_profiles_v1';
const WELCOME_KEY = 'field532_welcomed_v1';
const CUSTOM_KEYS_STORAGE = 'field532_mifare_keys_v1';

const log = new InteractionLog();
const driver = new PN532Driver(log);
const tags = new TagManager(driver);
const emulator = new CardEmulator(driver);
const fido2Emu = new VirtualFido2KeyEmulator(driver);
const honeypot = new ReaderHoneypot(driver);

window.pn532App = function () {
  return {
    dark: window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches,
    tab: 'read',
    _initialized: false,
    connected: false,
    busy: false,
    transportMode: WebSerialTransport.isSupported() ? 'webserial' : (WebUsbTransport.isSupported() ? 'webusb' : 'bridge'),
    webSerialSupported: WebSerialTransport.isSupported(),
    webUsbSupported: WebUsbTransport.isSupported(),
    bridgeAvailable: false,
    bridgePorts: [],
    selectedBridgePort: '',
    baudrate: 115200,
    connectionLabel: '',
    connectionDiag: null,
    fido2EmuUid: 'F1D002',
    fido2EmuState: { running: false, uid: '08 F1 D0 02', credentialCount: 0, tapCount: 0, registerCount: 0, authCount: 0, lastEvent: 'Idle' },
    fido2EmuTestResult: null,
    prngAuditSamples: 8,
    prngAuditBlock: 0,
    prngAuditResult: null,
    ntag424EncFilePlain: 'FIELD532_SECRET!',
    ntag424EncFileHex: '',
    ntag424EncFileOut: '',
    boardProfile: { ...BOARD_PROFILES.generic },
    firmware: null,
    rfFieldOn: true,
    presets: TERMINAL_PRESETS,
    apduPresets: APDU_PRESETS,
    uriPrefixes: URI_PREFIXES,

    // Read tab
    lastTag: null,
    detectingTag: null,
    keyVaultEntries: [],
    showKeyVaultPanel: false,
    showDecryptedPages: false,
    memViewPlaintext: false,
    importedBundle: null,
    bundleSearch: '',
    readStegoPass: '',
    readStegoDecrypted: '',
    multiTargets: [],
    emvPublicResult: null,
    felicaServiceHex: '090F',
    felicaServiceResult: null,
    compareTag: null,
    tagDiff: null,
    readPassword: '',
    autoRead: true,
    _autoReadActive: false,
    welcomeOpen: false,
    helpModalOpen: false,
    helpModalTab: 'about',
    readmeHtml: '',
    readmeLoaded: false,
    expandedRecords: {},
    inspected: null,
    inspectPinned: false,
    inspectActiveKey: '',
    _structuredCacheKey: '',
    _structuredCacheSections: [],
    editPageNum: null,
    editPageHex: '',
    editMifareBlock: null,
    editMifareHex: '',
    editFelicaBlock: null,
    editFelicaHex: '',
    editByteCells: [],
    editByteOrig: [],

    // Write tab
    writeRecords: [],
    writePassword: '',
    writeShow224Key: false,
    writeShow424Key: false,
    writeVerify: true,
    writePrependLockTlv: false,
    writeLockTlvMode: 'auto', // 'auto' | 'A0 0C 34' | '88 0A 66' | 'E8 0E 66' | '90 0A 34' | 'A0 10 44' | 'custom'
    writeLockTlvCustomHex: 'A0 0C 34',
    writeLockTlvHex: '',
    writeLockTlvSourceChip: '',
    lockTlvPresets: LOCK_CONTROL_TLV_PRESETS,
    writeHiddenMode: 'none', // 'none' | 'stego' | 'raw'
    writeHiddenText: '',
    writeHiddenPassphrase: '',
    writeHiddenAsHex: false,
    targetCapacity: 504,
    ndefSize: { ndef_bytes: 0, tlv_bytes: 0, lock_tlv_bytes: 0 },
    dragIdx: -1,
    dragOverIdx: -1,
    modalOpen: false,
    editIdx: -1,
    draft: { kind: 'text' },
    draftShowId: false,
    _recSeq: 1,
    batchWriteRunning: false,
    batchWriteCount: 0,
    profiles: [],
    profileName: '',

    // Clone & Tools
    cloneMode: 'ndef',
    filamentPresets: FILAMENT_PRESETS,
    crealityMaterialCodes: CREALITY_CFS_MATERIALS,
    filamentForm: {
      format: 'bambu_lab',
      preset: 'pla_basic',
      brand: 'Bambu Lab',
      material: 'PLA',
      detailed_material: 'PLA Basic',
      modifier: 'Basic',
      color_hex: '#FF5500',
      secondary_color_hex: '',
      color_name: 'Orange',
      min_temp_c: 190,
      max_temp_c: 230,
      target_temp_c: 220,
      bed_temp_c: 55,
      bed_min_temp_c: 45,
      bed_max_temp_c: 65,
      drying_temp_c: 45,
      drying_time_h: 8,
      diameter_mm: 1.75,
      nozzle_diameter_mm: 0.4,
      spool_weight_g: 1000,
      filament_length_m: 330,
      spool_width_mm: 66.25,
      density_g_cm3: 1.24,
      material_id: 'GFA00',
      variant_id: 'A00-K0',
      sku: 'AHPLA-101',
      serial: '000001',
      creality_code: '100001',
      mifare_key_hex: 'FFFFFFFFFFFF',
    },
    clonePassword: '',
    batchCloneRunning: false,
    batchCloneCount: 0,
    erasePassword: '',
    eraseFormat: true,
    pwdForm: { password: '', pack: '0000', auth0: 4, authLimit: 0, protectRead: false, currentPassword: '' },
    mirrorCardMode: 'ntag21x', // 'ntag21x' | 'ntag22x'
    mirrorForm: { mirrorConf: 0, mirrorByte: 0, mirrorPage: 4, counterEn: false, counterPwdProt: false, strongMod: false, passwordHex: '' },
    ntag22xChips: NTAG22X_CHIPS,
    ntag22xForm: {
      chip: 'NTAG 224 DNA',
      urlTemplate: 'https://example.com/tap?m={UID}x{CTR}x{CMAC}',
      prependLockTlv: false,
      sunKeyHex: NTAG22X_ZERO_KEY_HEX,
      aesKeyHex: NTAG22X_ZERO_KEY_HEX,
      activeForReadWrite: false,
      passwordHex: '',
      enableAuth0: false,
      auth0Page: 4,
      protectRead: false,
      authLim: 0,
      storeTtStatus: false,
    },
    ntag22xKeyWriteOpen: false,
    ntag22xKeyWrite: {
      newSunKeyHex: '',
      newAesKeyHex: '',
      newPasswordHex: '',
      newPackHex: '0000',
      lockSunKey: false,
      lockAesKey: false,
    },
    ntag22xAuthTestResult: null,
    ntag22xTestCounter: 1,
    ntag22xTestTap: null,
    ntag22xVerifyUrl: '',
    ntag22xVerifyResult: null,
    ntag22xReplayMap: {},
    ntag22xSimForm: {
      uidHex: '043302218D3D00',
      counter: 1,
      ttPreset: 'CC00000000',
    },
    ntag22xSimActive: false,
    ntag22xSimLastTap: null,
    customKeys: [],
    newCustomKey: '',
    vbForm: { block: 4, value: 100, backupAddr: 4, delta: 10, keyHex: 'FFFFFFFFFFFF', keyType: 'A' },
    ulcForm: { mode: 'ulc', keyHex: ULTRALIGHT_C_DEFAULT_KEY, newKeyHex: ULTRALIGHT_C_DEFAULT_KEY, aesKeyHex: NTAG22X_ZERO_KEY_HEX, newAesKeyHex: NTAG22X_ZERO_KEY_HEX, auth0: 48, auth1: 0, cmacProt: false, activeForReadWrite: false },
    magicForm: { mode: 'gen2', uidHex: '01020304', sakHex: '08', atqaHex: '0400', keyHex: 'FFFFFFFFFFFF', keyBHex: '', keyType: 'auto', gen4PasswordHex: '00000000', gen4UidLen: 4, gen4ShadowMode: 0 },
    magicProbeResult: null,
    unbrickForm: {
      strategy: 'auto',
      targetUidHex: '01020304',
      sakHex: '08',
      atqaHex: '0400',
      keyHex: 'FFFFFFFFFFFF',
      keyBHex: '',
      gen4PasswordHex: '00000000',
      rawBlock0Hex: '',
    },
    unbrickProbe: null,
    unbrickResult: null,
    mfcBlockForm: { block: 4, hex: '00000000000000000000000000000000', keyHex: 'FFFFFFFFFFFF', keyType: 'A', useGen1a: false, useGen4: false },
    dataAccessPresets: DATA_BLOCK_ACCESS_PRESETS,
    trailerAccessPresets: TRAILER_ACCESS_PRESETS,
    trailerCalc: { keyA: 'FFFFFFFFFFFF', keyB: 'FFFFFFFFFFFF', b0: '000', b1: '000', b2: '000', tr: '001', gpb: '69' },
    ev1Counters: null,
    ev1IncrIdx: 0,
    ev1IncrDelta: 1,
    i2cSector: 0,
    dfForm: { aidHex: '000000', keyNo: 0, keyHex: '00000000000000000000000000000000', fileId: 0, offset: 0, length: 32, dataHex: '' },
    dfResult: '',
    cipurseForm: { aidHex: '4144204631', keyNo: 1, keyHex: '00000000000000000000000000000000', fileIdHex: '2FF7', offset: 0, length: 32, dataHex: '' },
    cipurseResult: '',
    sunForm: { piccDataHex: '', cmacHex: '', sdmEncKeyHex: NTAG424_ZERO_KEY_HEX, sdmMacKeyHex: NTAG424_ZERO_KEY_HEX, macInputAscii: '' },
    sunResult: null,
    ntag424Form: {
      urlTemplate: 'https://example.com/tap?p={PICC}&c={CMAC}',
      preset: 'locked_enc', // 'locked_enc' | 'open_enc' | 'locked_plain' | 'open_plain'
      accessHex: '00E0',
      authKeyHex: NTAG424_ZERO_KEY_HEX,
      sdmMetaReadKeyNo: 0,
      sdmEncKeyHex: NTAG424_ZERO_KEY_HEX,
      sdmFileReadKeyNo: 0,
      sdmMacKeyHex: NTAG424_ZERO_KEY_HEX,
      macInputScope: 'dynamic_span', // 'dynamic_span' | 'empty_sv2' | 'uri_body'
    },
    ntag424KeyRotOpen: false,
    ntag424KeyRot: {
      keyNo: 0,
      oldKeyHex: NTAG424_ZERO_KEY_HEX,
      newKeyHex: '',
      keyVersion: 1,
    },
    ntag424TestCounter: 1,
    ntag424TestTap: null,
    ntag424RealUidResult: null,
    ntag424TtResult: null,
    ntag424VerifyUrl: '',
    ntag424RawVerifyOpen: false,
    ntag424ReplayMap: {},
    ntag424SimForm: {
      uidHex: '04112233445566',
      counter: 1,
      ttStatus: 'CC',
    },
    ntag424SimActive: false,
    ntag424SimLastTap: null,
    thruForm: {
      mode: 'auto',
      writeMode: 'st25tb',
      blockAddr: 7,
      dataHex: '11 22 33 44',
      picopassKeyHex: '',
      picopassMacHex: '',
      maxBlocks: 32,
    },
    thruResult: '',
    rfTraceFilter: '',
    aimeForm: {
      accessCode: '1234-5678-9012-3456-7890',
      currentKeyHex: 'FFFFFFFFFFFF',
    },
    aimeResult: '',
    snepForm: {
      source: 'write_tab',
      quickInput: 'https://ajrisi.github.io/field532',
      baudCode: 2,
      activeMode: true,
      useServiceName: false,
    },
    snepListening: false,
    snepResult: '',
    lockArmed: false,
    lockPhrase: '',
    lockPreview: null,

    // Emulate
    emulation: emulator.status(),
    emuProtocol: 'type4', // 'type4' | 'felica'
    emuSource: 'last_tag',
    emuCustomHex: '',
    emuUid: '123456',
    emuWritable: false,
    emuFelicaIdm: '01FE010203040506',
    emuFelicaPmm: '0101010101010101',

    // Terminal
    termHex: '02',
    termMode: 'pn532', // 'pn532' | 'apdu' | 'raw_14443a' | 'raw'
    termSelectCard: true,
    termRawTxCrc: true,
    termRawRxCrc: true,
    termRawTxLastBits: 8,
    termHistory: [],

    // Activity Log
    logs: [],
    logSearch: '',
    logCat: '',
    logShowBytes: true,

    // Hardware
    hwResult: '',
    regAddr: '6302',
    regVal: '00',
    gpio: null,
    hwGpioArmed: false,
    paramFlags: 0x14,
    rfRetries: 0x20,
    rfGainLevels: RF_GAIN_LEVELS,
    rfGainCode: 0x40,
    rfGainLabel: '',
    hsBaud: 115200,
    lastBaudCheck: null,
    samMode: 1,
    analogPreset: 'default',
    selfTestRunning: false,
    selfTestReport: null,

    // Clone & Tools collapsible cards (#1 Clone and #2 Erase default to open)
    cloneCardsOpen: { clone_dup: true, clone_erase: true },
    // Labs
    labsOpen: {},
    appVersion: FIELD532_VERSION,
    // Section: External Reader Interrogator & APDU Honeypot
    honeypotState: { running: false, mode: 'audit_reject', uid: '08 53 20 01', sessions: [], summary: { sessionCount: 0, totalApdus: 0, uidOnlySessions: 0, probedTargets: [], findings: [] } },
    honeypotMode: 'audit_reject',
    honeypotUid: '532001',
    honeypotRulesText: '# Scripted APDU Responder Rules (PREFIX_HEX -> REPLY_HEX)\n00A4040007D2760000850101 -> 9000\n9060 -> 04010112001A059100\n* -> 6A82',
    // Section: Forensic Case Workspace, Fleet Auditor, Sealed Bundles & Air-Gap Integrity
    caseMeta: { caseId: '', analyst: '', notes: '' },
    caseFleet: [],
    fleetAudit: null,
    bundleVerifyResult: null,
    airGapAudit: null,
    // Section: Offline KDF Workbench, NTAG 424 SDM & ePassport BAC
    kdfForm: { method: 'an10922', masterKeyHex: '00112233445566778899AABBCCDDEEFF', uidHex: '', aidHex: '3042F5', systemIdHex: '', sector: 1 },
    kdfResult: null,
    sdmCfgForm: { accessHex: 'E0EE', uidMirror: true, ctrMirror: true, piccDataOffset: 32, sdmMacInputOffset: 64, sdmMacOffset: 64, sdmMetaReadKeyNo: 0, sdmFileReadKeyNo: 0 },
    bacForm: { docNumber: '', dob: '', expiry: '' },
    bacDerived: null,
    bacAuthResult: null,
    // Section: Multi-Step Protocol Sequencer & NDEF Boundary Vector Generator
    sequencerPresets: SEQUENCER_PRESETS,
    seqScript: SEQUENCER_PRESETS[0].script,
    seqRunning: false,
    seqAbort: false,
    seqResult: null,
    ndefBoundaryVectors: NDEF_BOUNDARY_VECTORS,
    selectedBoundaryVec: 'empty_record',
    boundaryPreview: null,
    // Section: Relay Timing Profiler (Lab #5), 2D RF Shmoo Plotter (Lab #12) & RF Perimeter Logger (Lab #9)
    timingSamples: 30,
    timingProbeMode: 'poll',
    timingRunning: false,
    timingAbort: false,
    timingProgress: null,
    timingResult: null,
    shmooRunning: false,
    shmooAbort: false,
    shmooProgress: null,
    shmooResult: null,
    perimRunning: false,
    perimPollCard: false,
    perimEvents: [],
    otherChipDefaults: OTHER_CHIP_FACTORY_DEFAULTS,
    tier4KeyCount: MIFARE_TIER4_KEY_COUNT,
    keyScanPreset: 'all_public',
    keyScanCustomKeys: [],
    keyScanCustomName: '',
    keyScanCustomPaste: '',
    keyScanScope: 'locked', // 'locked' | 'all' | 'single'
    keyScanSingleSector: 1,
    keyScanTryA: true,
    keyScanTryB: true,
    keyScanStopFirst: true,
    keyScanRunning: false,
    keyScanAbort: false,
    keyScanProgress: null,
    keyScanResult: null,
    keyScanShowOtherRef: false,
    rfSnifferRunning: false,
    rfSnifferAudio: false,
    rfSnifferSamples: [],
    rfSnifferHits: 0,
    ookText: 'CQ FIELD532',
    ookMode: 'morse', // 'morse' | 'data'
    ookSpeedMs: 70,
    ookRunning: false,
    ookRxRunning: false,
    ookLastInfo: '',
    radarBaseline: null,
    radarResult: null,
    presenceRunning: false,
    presenceAudio: false,
    presenceUid: '',
    presenceWebhook: '',
    presenceCopyUid: false,
    presenceState: 'idle',
    presenceLog: [],
    cwLevel: 63,
    cwBreathing: false,
    sramInput: '',
    sramAsHex: false,
    sramOutput: null,
    gpioRule: { uid: '', pin: 'P32', pinBit: 2, action: 'pulse', pulseMs: 500, armed: false },
    trngBytes: 32,
    trngResult: null,
    benchSweepGains: true,
    benchResult: null,
    walletResult: null,
    tamperResult: null,
    ecpPresets: APPLE_ECP_PRESETS,
    ecpSelected: 'transit',
    ecpCustomHex: '6A 02 C8 01 00 03 00 02 79 00 00 00 00 00 00',
    ecpTermType: 2,
    ecpSubType: 6,
    ecpTciHex: '000000',
    ecpLoopRunning: false,
    ecpResult: '',
    stegoSecret: '',
    stegoPassphrase: '',
    stegoResult: '',
    forensicsResult: null,
    transitResult: null,
    dynEmuQueue: 'https://example.com/clue-1\nhttps://example.com/clue-2\nTap #{{COUNT}} at {{TIME}}',
    dynEmuActive: false,
    dynEmuIndex: 0,
    launchKeyA: '',
    launchKeyB: '',
    launchResult: null,
    launchWebhook: '',
    launchArmed: false,
    launchWatchState: 'idle', // 'idle' | 'running' | 'triggered'
    launchLastTriggerTs: 0,
    // Asymmetric Keypair, Signing & Encrypted Card Lab (field532:crypto)
    kp: {
      genAlg: 'ed25519',
      label: '',
      privInput: '',
      pubInput: '',
      privParsed: null,
      pubParsed: null,
      privError: '',
      pubError: '',
      privCardPassword: '',
      rememberPrivPassword: false, // default OFF so private-key passphrases are not retained across writes
      sessionPrivPassword: '',
      promptPasswordOpen: false,
      promptPasswordInput: '',
      promptPasswordReason: '',
      _pendingPwdResolve: null,
      preserveNdef: true,
      hideAfterFe: false,
      messageText: '',
      lastDetectedCard: null,
      slotA: null,
      slotB: null,
      matchMode: 'keypair', // 'keypair' | 'signed_pub' | 'sealed_pub' | 'encrypted_priv'
      requireSimultaneous: false,
      scanning: false,
      scanAbort: false,
      scanStatus: 'Idle',
      matchResult: null,
      webhookUrl: '',
      webhookArmed: false,
      webhookState: 'idle', // 'idle' | 'running' | 'triggered'
      webhookLastTriggerTs: 0,
    },
    // Tag UID Webhooks Page (Persisted in localStorage + JSON Export/Import)
    hooks: {
      entries: [],
      active: false,
      watchState: 'idle', // 'idle' | 'running' | 'triggered'
      sortBy: 'url', // 'url' | 'uid' | 'method' | 'label'
      sortDir: 'asc',
      filterText: '',
      draftUid: '',
      draftLabel: '',
      draftMethod: 'POST',
      draftUrl: '',
      readingTag: false,
      recentLog: [],
    },
    rhythmPatterns: RHYTHM_PATTERNS,
    rhythmSelected: 'heartbeat',
    rhythmRunning: false,
    fmBands: FM_HARMONIC_BANDS,
    fmBand: 'fm94',
    fmTxText: 'FIELD532',
    fmTxMode: 'packet', // 'morse' | 'packet'
    fmBitMs: 55,
    fmRunning: false,
    fmTxInfo: '',
    fmRxMode: 'packet', // 'packet' | 'morse'
    fmRxRunning: false,
    fmRxResult: null,
    // 2-Unit NFC-DEP Link (Air-Gapped File Transfer, Chat & Link Benchmark)
    p2pBaud: 2, // 0=106k, 1=212k, 2=424k
    p2pPassphrase: '',
    p2pUseEcdh: true,
    p2pSas: null,
    p2pSelectedFile: null, // { name, mime, bytes }
    p2pRunning: false,
    p2pAbort: false,
    p2pProgress: null,
    p2pReceivedFile: null,
    p2pStatus: '',
    p2pChatInput: '',
    p2pChatReply: 'Received OK',
    p2pChatLog: [],
    p2pBenchResult: null,
    dockingRunning: false,
    dockingBeaconRunning: false,
    dockingAudio: false,
    dockingState: 'IDLE',
    dockingQuality: 0,
    dockingMs: null,
    dockingHistory: [],
    dockingBeaconCount: 0,

    toast: { show: false, msg: '', kind: 'info', _t: null },

    recordTypes: [
      { kind: 'text', icon: '📝', label: 'Text', hint: 'Plain text + lang' },
      { kind: 'uri', icon: '🔗', label: 'URL / URI', hint: 'Website or shortcut' },
      { kind: 'wifi', icon: '📶', label: 'Wi-Fi', hint: 'Tap to join Wi-Fi' },
      { kind: 'vcard', icon: '👤', label: 'Contact', hint: 'vCard 3.0' },
      { kind: 'calendar', icon: '📅', label: 'Calendar', hint: 'VEVENT invite' },
      { kind: 'smart_poster', icon: '🪧', label: 'Smart Poster', hint: 'URL + title + action' },
      { kind: 'email', icon: '✉️', label: 'Email', hint: 'mailto: link' },
      { kind: 'tel', icon: '📞', label: 'Phone', hint: 'tel: number' },
      { kind: 'sms', icon: '💬', label: 'SMS', hint: 'Number + message' },
      { kind: 'geo', icon: '📍', label: 'Location', hint: 'GPS lat/lon' },
      { kind: 'address', icon: '🗺️', label: 'Street Address', hint: 'Maps geo:0,0?q=' },
      { kind: 'bluetooth', icon: '🎧', label: 'Bluetooth Classic', hint: 'Classic OOB MAC' },
      { kind: 'ble_oob', icon: '📡', label: 'Bluetooth LE OOB', hint: 'BLE AD pairing' },
      { kind: 'social', icon: '👤', label: 'Social Profile', hint: 'GitHub, X, IG...' },
      { kind: 'facetime', icon: '📹', label: 'FaceTime', hint: 'Video / Audio call' },
      { kind: 'shortcut', icon: '⚡', label: 'Apple Shortcut', hint: 'shortcuts:// trigger' },
      { kind: 'crypto_uri', icon: '🪙', label: 'Crypto Payment', hint: 'BTC / ETH / SOL / LTC' },
      { kind: 'search', icon: '🔎', label: 'Web Search', hint: 'Google / DDG / Wiki' },
      { kind: 'totp', icon: '🔑', label: 'TOTP / 2FA Seed', hint: 'otpauth://totp/' },
      { kind: 'matter', icon: '🏠', label: 'Matter Setup', hint: 'MT:... smart home' },
      { kind: 'wifi_dpp', icon: '📶', label: 'Wi-Fi Easy Connect', hint: 'DPP:... onboarding' },
      { kind: 'ndpp', icon: '♻️', label: 'Product Passport', hint: 'text/ndpp JSON' },
      { kind: 'filament', icon: '3D', label: '3D Printer Filament', hint: 'OpenSpool / OpenTag3D' },
      { kind: 'windows_launch', icon: '🪟', label: 'Windows LaunchApp', hint: 'Win Store / App' },
      { kind: 'handover', icon: '🤝', label: 'Handover Select', hint: 'RTD Hs / Hr' },
      { kind: 'signature', icon: '✍️', label: 'NFC Signature', hint: 'RTD Sig' },
      { kind: 'aar', icon: '📱', label: 'Launch App', hint: 'Android AAR' },
      { kind: 'mime', icon: '📄', label: 'MIME / File', hint: 'JSON, binary, file' },
      { kind: 'external', icon: '🧩', label: 'External', hint: 'domain:type' },
      { kind: 'f532_crypto', icon: '🔐', label: 'Field532 Crypto', hint: 'Key / Signed / Enc' },
      { kind: 'absolute_uri', icon: '🌐', label: 'Absolute URI', hint: 'TNF 0x03 URI' },
      { kind: 'raw', icon: '🧱', label: 'Raw / Empty', hint: 'Any TNF & hex' },
    ],

    async init() {
      if (this._initialized) return;
      this._initialized = true;
      let logSyncPending = false;
      log.subscribe(() => {
        if (logSyncPending) return;
        logSyncPending = true;
        const flushLogs = () => {
          logSyncPending = false;
          this.logs = [...log.entries];
        };
        if (typeof requestAnimationFrame === 'function') requestAnimationFrame(flushLogs);
        else setTimeout(flushLogs, 16);
      });
      emulator.onUpdate = (st) => { this.emulation = st; };
      fido2Emu.onUpdate = (st) => { this.fido2EmuState = st; };
      honeypot.onUpdate = (st) => { this.honeypotState = st; };
      this.loadProfiles();
      this.loadCustomKeys();
      this.loadHooks();

      // Propagate self-documenting label tooltips onto every associated input/select/textarea
      // so hovering either a field label or its control always explains the value and units.
      if (typeof document !== 'undefined') {
        const propagateTips = () => {
          document.querySelectorAll('.field').forEach((fld) => {
            const lbl = fld.querySelector('label[title]');
            if (!lbl) return;
            const tip = lbl.getAttribute('title');
            if (!tip) return;
            fld.querySelectorAll('input, select, textarea').forEach((el) => {
              if (!el.getAttribute('title')) el.setAttribute('title', tip);
            });
          });
          document.querySelectorAll('label[title] > input[type="checkbox"]').forEach((cb) => {
            if (!cb.getAttribute('title')) cb.setAttribute('title', cb.parentElement.getAttribute('title'));
          });
          document.querySelectorAll('label[title]').forEach((lbl) => {
            const sib = lbl.nextElementSibling;
            if (sib && ['INPUT', 'SELECT', 'TEXTAREA'].includes(sib.tagName) && !sib.getAttribute('title')) {
              sib.setAttribute('title', lbl.getAttribute('title'));
            }
          });
        };
        setTimeout(propagateTips, 0);
      }

      // Register Service Worker for offline PWA support
      if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')) {
        navigator.serviceWorker.register('./sw.js').catch(() => {});
      }
      window.addEventListener('appinstalled', () => {
        this.notify('Field532 installed as an app!');
      });

      // Cross-tab hardware coordination (focused tab tells background tabs to release PN532)
      this._tabId = `tab-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      this._hwReleaseWaiters = [];
      const HW_CLAIM_KEY = 'field532_hw_claim_v1';
      const handleHwMsg = async (msg) => {
        if (!msg || msg.tabId === this._tabId) return;
        if (msg.type === 'claim') {
          if ((this.connected || driver.connected) && this.transportMode !== 'mock') {
            await this.disconnect();
            this.notify('PN532 released to active Field532 tab', 'info');
            this._postHwMsg({ type: 'released', tabId: this._tabId, ts: Date.now() });
          }
        } else if (msg.type === 'released') {
          const waiters = this._hwReleaseWaiters.splice(0);
          for (const fn of waiters) fn();
        }
      };
      this._postHwMsg = (msg) => {
        try { if (this._hwChannel) this._hwChannel.postMessage(msg); } catch {}
        try { localStorage.setItem(HW_CLAIM_KEY, JSON.stringify(msg)); } catch {}
      };
      if (typeof BroadcastChannel !== 'undefined') {
        try {
          this._hwChannel = new BroadcastChannel('field532-hw-lock');
          this._hwChannel.onmessage = (ev) => { handleHwMsg(ev.data); };
        } catch {}
      }
      if (typeof window !== 'undefined') {
        window.addEventListener('storage', (ev) => {
          if (ev.key === HW_CLAIM_KEY && ev.newValue) {
            try { handleHwMsg(JSON.parse(ev.newValue)); } catch {}
          }
        });
        const onTabFocus = () => {
          if (document.visibilityState === 'visible' && !this.connected && this.transportMode !== 'mock') {
            this._postHwMsg({ type: 'claim', tabId: this._tabId, ts: Date.now() });
          }
        };
        document.addEventListener('visibilitychange', onTabFocus);
        window.addEventListener('focus', onTabFocus);
        window.addEventListener('pagehide', () => {
          if (driver.connected) driver.disconnect().catch(() => {});
        });
      }

      // Listen for Web Serial & WebUSB hot-plug / unplug events (only auto-connect in the visible/focused tab)
      if (this.webSerialSupported && navigator.serial.addEventListener) {
        navigator.serial.addEventListener('connect', async (ev) => {
          if (!this.connected && ev.target && (typeof document === 'undefined' || document.visibilityState === 'visible')) {
            this.transportMode = 'webserial';
            await this.connect(ev.target, true);
          }
        });
        navigator.serial.addEventListener('disconnect', async () => {
          if (this.connected && this.transportMode === 'webserial') {
            await this.disconnect();
            this.notify('PN532 USB device disconnected', 'info');
          }
        });
      }
      if (this.webUsbSupported && navigator.usb.addEventListener) {
        navigator.usb.addEventListener('connect', async (ev) => {
          if (!this.connected && !this.webSerialSupported && ev.device && (typeof document === 'undefined' || document.visibilityState === 'visible')) {
            this.transportMode = 'webusb';
            await this.connect(ev.device, true);
          }
        });
        navigator.usb.addEventListener('disconnect', async (ev) => {
          if (this.connected && this.transportMode === 'webusb' && (!ev.device || !driver.transport || driver.transport._device === ev.device)) {
            await this.disconnect();
            this.notify('PN532 WebUSB device disconnected', 'info');
          }
        });
      }

      // 1. Check optional local Python bridge only when served by pn532_bridge.py (avoids 404 on static hosts)
      const bridgeMeta = document.querySelector('meta[name="field532-bridge"]');
      if (bridgeMeta) {
        const info = await PythonBridgeTransport.probe();
        if (info && info.bridge) {
          this.bridgeAvailable = true;
          this.bridgePorts = info.ports || [];
          this.selectedBridgePort = info.auto_port || '';
          if (!this.webSerialSupported || info.auto_connect) {
            this.transportMode = 'bridge';
            await this.connect(null, true);
          }
        }
      }

      // 2. Try all previously granted Web Serial ports automatically (prefer known PN532 USB-UART bridges)
      if (!this.connected && this.webSerialSupported && navigator.serial.getPorts) {
        try {
          const granted = await navigator.serial.getPorts();
          const prefVids = new Set([0x1a86, 0x10c4, 0x0403, 0x067b]);
          const rankPort = (p) => {
            const info = p.getInfo?.() || {};
            if (info.usbVendorId === 0x1a86 && (info.usbProductId === 0x55d3 || info.usbProductId === 0x7523)) return 0;
            return prefVids.has(info.usbVendorId) ? 1 : 2;
          };
          const sorted = [...granted].sort((a, b) => rankPort(a) - rankPort(b));
          for (const port of sorted) {
            this.transportMode = 'webserial';
            await this.connect(port, true);
            if (this.connected) break;
          }
        } catch {}
      }

      // 2a-usb. On Android OTG / WebUSB-only browsers, auto-reconnect previously authorized NULLLAB / Teyleten USB devices
      if (!this.connected && !this.webSerialSupported && this.webUsbSupported && navigator.usb.getDevices) {
        try {
          const usbDevs = await navigator.usb.getDevices();
          const rankUsb = (d) => (d.vendorId === 0x1a86 && (d.productId === 0x55d3 || d.productId === 0x7523) ? 0 : 1);
          const matching = usbDevs
            .filter((d) => WEBUSB_DEVICE_FILTERS.some((f) => (!f.vendorId || f.vendorId === d.vendorId) && (!f.productId || f.productId === d.productId)))
            .sort((a, b) => rankUsb(a) - rankUsb(b));
          for (const dev of matching) {
            this.transportMode = 'webusb';
            await this.connect(dev, true);
            if (this.connected) break;
          }
        } catch {}
      }

      // 2b. Restore persisted decryption Key Vault entries from browser localStorage
      keyVault.load();
      this.keyVaultEntries = keyVault.listEntries();

      // 3. First-time welcome modal (shows once; once dismissed, never re-appears automatically)
      const welcomed = localStorage.getItem(WELCOME_KEY) === '1';
      if (!welcomed) {
        this.welcomeOpen = true;
      }
    },

    dismissWelcome() {
      this.welcomeOpen = false;
      try { localStorage.setItem(WELCOME_KEY, '1'); } catch {}
    },

    async openReadmeTab(sectionId = '') {
      this.tab = 'readme';
      if (!this.readmeLoaded) await this.loadReadme();
      if (sectionId && typeof document !== 'undefined') {
        const scrollToTarget = () => {
          const el = document.getElementById(sectionId);
          if (!el) return;
          el.scrollIntoView({ behavior: 'smooth', block: 'start' });
          el.classList.add('md-flash');
          setTimeout(() => el.classList.remove('md-flash'), 1200);
        };
        if (typeof requestAnimationFrame === 'function') {
          requestAnimationFrame(() => setTimeout(scrollToTarget, 30));
        } else {
          setTimeout(scrollToTarget, 30);
        }
      }
    },

    async loadReadme() {
      try {
        const r = await fetch('./README.md', { cache: 'no-store' });
        if (r.ok) {
          this.readmeHtml = renderMarkdown(await r.text());
          this.readmeLoaded = true;
          return;
        }
      } catch {}
      if (typeof window !== 'undefined' && window.__FIELD532_README__) {
        this.readmeHtml = renderMarkdown(window.__FIELD532_README__);
        this.readmeLoaded = true;
      } else {
        this.readmeHtml = '<p class="muted">Could not load README.md.</p>';
      }
    },

    notify(msg, kind = 'ok') {
      clearTimeout(this.toast._t);
      this.toast = { show: true, msg, kind, _t: setTimeout(() => { this.toast.show = false; }, 3800) };
    },

    async _claimHardwareFromOtherTabs() {
      if (typeof this._postHwMsg !== 'function') return;
      await new Promise((resolve) => {
        let done = false;
        const finish = () => { if (!done) { done = true; resolve(); } };
        if (Array.isArray(this._hwReleaseWaiters)) this._hwReleaseWaiters.push(finish);
        this._postHwMsg({ type: 'claim', tabId: this._tabId, ts: Date.now() });
        setTimeout(finish, 260);
      });
    },

    async connect(preGrantedPort = null, silentFail = false) {
      if (this.busy) return;
      this.busy = true;
      try {
        let transport;
        const requestedBaud = Number(this.baudrate) || 115200;
        // Connect immediately at 115,200 bps; Turbo HSU (460.8k/921.6k/1.288M) is opt-in via the baud selector or Hardware tab
        // so macOS CDC-ACM / Web Serial drivers that cannot lock 1.288 Mbps never strand the PN532 mid-connect.
        let opts = { baudrate: requestedBaud, autoTurbo: false };
        if (this.transportMode !== 'mock') {
          await this._claimHardwareFromOtherTabs();
        }
        if (this.transportMode === 'webserial') {
          transport = new WebSerialTransport();
          if (preGrantedPort) opts.port = preGrantedPort;
        } else if (this.transportMode === 'webusb') {
          transport = new WebUsbTransport();
          if (preGrantedPort) opts.device = preGrantedPort;
        } else if (this.transportMode === 'bridge') {
          transport = new PythonBridgeTransport();
          opts.port = this.selectedBridgePort;
        } else {
          transport = new MockPN532Transport(new MockNTAG215());
        }
        const fw = await driver.connect(transport, opts);
        this.connectionDiag = null;
        this.boardProfile = driver.boardProfile || transport.boardProfile || { ...BOARD_PROFILES.generic };
        let turboRes = driver.lastTurboResult || null;
        if (
          !turboRes
          && requestedBaud !== 115200
          && driver.currentBaudRate !== requestedBaud
          && typeof transport.setBaudRate === 'function'
        ) {
          turboRes = await driver.negotiateTurboBaud({
            candidates: [requestedBaud, driver.currentBaudRate, 115200],
            bursts: 3,
          }).catch(() => null);
        }
        const activeBaud = Number(driver.currentBaudRate) || requestedBaud;
        this.baudrate = activeBaud;
        this.hsBaud = activeBaud;
        this.lastBaudCheck = turboRes
          ? { baud: turboRes.baud, speedup: turboRes.speedup, ...turboRes.loopback }
          : null;
        if (this.boardProfile.isNulllab && (!this.gpioRule.pin || this.gpioRule.pin === 'P32')) {
          this.gpioRule.pin = 'P71';
        }
        this.firmware = fw;
        this.connectionLabel = transport.label;
        this.rfFieldOn = driver.rfFieldOn;
        this.connected = true;
        this.dismissWelcome();
        const baudNote = this.baudrate > 115200 ? ` @ ${(this.baudrate / 1000000 >= 1 ? (this.baudrate / 1000000).toFixed(3) + ' Mbps' : (this.baudrate / 1000).toFixed(1) + ' kbps')}` : '';
        this.notify(`Connected: ${fw.icName} FW ${fw.firmware} (${transport.label}${baudNote})`);
        if (this.autoRead) this.toggleAutoRead();
      } catch (e) {
        if (!silentFail) {
          this.connectionDiag = diagnoseConnectionFailure(e, {
            transportMode: this.transportMode,
            boardProfile: (typeof transport !== 'undefined' && transport && transport.boardProfile) || this.boardProfile,
            usbInfo: (typeof transport !== 'undefined' && transport && transport.usbInfo) || null,
            webSerialSupported: this.webSerialSupported,
            webUsbSupported: this.webUsbSupported,
          });
          this.notify(e.message, 'err');
        }
      } finally {
        this.busy = false;
      }
    },

    async connectFromModal(mode) {
      this.transportMode = mode;
      await this.connect();
    },

    _hasActiveBackgroundLoop() {
      return Boolean(
        honeypot.running || this.batchWriteRunning || this.batchCloneRunning ||
        this.rfSnifferRunning || this.ookRunning || this.ookRxRunning ||
        this.presenceRunning || this.cwBreathing || this.ecpLoopRunning ||
        this.rhythmRunning || this.fmRunning || this.fmRxRunning ||
        this.p2pRunning || this.dockingRunning || this.dockingBeaconRunning ||
        this.perimRunning || this.keyScanRunning || this.seqRunning ||
        this.timingRunning || this.shmooRunning ||
        this.launchArmed || this.kp.scanning || this.kp.webhookArmed ||
        this.hooks.active
      );
    },

    async _stopAllBackgroundLoops() {
      this.batchWriteRunning = false;
      this.batchCloneRunning = false;
      this.rfSnifferRunning = false;
      this.ookRunning = false;
      this.ookRxRunning = false;
      this.presenceRunning = false;
      this.presenceState = 'idle';
      this.launchArmed = false;
      this.launchWatchState = 'idle';
      this.kp.scanAbort = true;
      this.kp.scanning = false;
      this.kp.webhookArmed = false;
      this.kp.webhookState = 'idle';
      this.hooks.active = false;
      this.hooks.watchState = 'idle';
      this.kp.sessionPrivPassword = '';
      if (this.kp._pendingPwdResolve) {
        this.kp._pendingPwdResolve(null);
        this.kp._pendingPwdResolve = null;
        this.kp.promptPasswordOpen = false;
      }
      this.cwBreathing = false;
      this.ecpLoopRunning = false;
      this.rhythmRunning = false;
      this.fmRunning = false;
      this.fmRxRunning = false;
      this.p2pAbort = true;
      this.p2pRunning = false;
      this.dockingRunning = false;
      this.dockingBeaconRunning = false;
      this.dockingState = 'IDLE';
      this.perimRunning = false;
      this.keyScanAbort = true;
      this.seqAbort = true;
      this.timingAbort = true;
      this.shmooAbort = true;
      this.dynEmuActive = false;
      this.ntag22xSimActive = false;
      this.ntag424SimActive = false;
      emulator.onTapComplete = null;
      this.snepListening = false;
      if (emulator.running) await emulator.stop();
      if (fido2Emu.running) await fido2Emu.stop();
      if (honeypot.running) await honeypot.stop();
    },

    async disconnect() {
      this.autoRead = false;
      await this._stopAllBackgroundLoops();
      this.keyScanRunning = false;
      this.seqRunning = false;
      this.timingRunning = false;
      this.shmooRunning = false;
      await driver.disconnect();
      this.connected = false;
      this.firmware = null;
      this.boardProfile = { ...BOARD_PROFILES.generic };
      this.baudrate = 115200;
      this.hsBaud = 115200;
      this.lastBaudCheck = null;
      this.connectionLabel = '';
      this.notify('Disconnected', 'info');
    },

    async _stopEmuIfRunning() {
      await this._stopAllBackgroundLoops();
    },

    _initDefaultInspector(tag) {
      this.inspectActiveKey = '';
      if (!tag) {
        this.inspected = null;
        this._lastInspectedPage = null;
        this._lastInspectedByte = null;
        return;
      }
      if (tag.pages && tag.pages.length) {
        const defaultPage = tag.family === 'type1' ? 0 : 3;
        this._lastInspectedPage = defaultPage;
        this._lastInspectedByte = 0;
        this.inspected = describeType2Byte(tag, defaultPage, 0, { viewPlaintext: this.memViewPlaintext });
      } else if (tag.sectors && tag.sectors.length) {
        this._lastInspectedPage = null;
        this._lastInspectedByte = null;
        const firstAuthed = tag.sectors.find((s) => s.authed && s.blocks && s.blocks.length);
        if (firstAuthed) {
          this.inspected = describeMifareClassicByte(tag, firstAuthed.sector, firstAuthed.blocks[0].block, null);
        } else {
          this.inspected = null;
        }
      } else {
        this._lastInspectedPage = null;
        this._lastInspectedByte = null;
        const secs = this.structuredMemorySections(tag);
        if (secs.length) {
          const sdmSec = secs.find((s) => s.id === 't4_ndef' && s.sdmSpans && s.sdmSpans.length);
          if (sdmSec) {
            const targetOff = sdmSec.sdmSpans[0].offset;
            const rIdx = Math.floor(targetOff / 16);
            const bIdx = targetOff % 16;
            this.inspected = describeStructuredMemoryByte(tag, 't4_ndef', rIdx, bIdx);
          } else {
            const aibSec = secs.find((s) => s.id === 't3_ndef');
            const firstSec = aibSec || secs[0];
            this.inspected = describeStructuredMemoryByte(tag, firstSec.id, 0, 0);
          }
        } else {
          this.inspected = null;
        }
      }
    },

    _activateReadTag(tag, { multiTargets = [], pauseAutoRead = false, keepBundle = false, autoRevealKeys = true, preserveDecrypted = false } = {}) {
      if (pauseAutoRead && this.autoRead) {
        this.autoRead = false;
      }
      if (!keepBundle) {
        activeBundleBytes = null;
        this.importedBundle = null;
        this.bundleSearch = '';
      }
      if (tag && !tag.filament_tag) {
        tag.filament_tag = detectFilamentTag(tag);
      }
      this._applyKeyVaultToTag(tag, { autoReveal: autoRevealKeys, preserveExisting: preserveDecrypted });
      this.lastTag = tag;
      this.multiTargets = Array.isArray(multiTargets) ? multiTargets : [];
      this.showDecryptedPages = false;
      this.memViewPlaintext = false;
      this.readStegoDecrypted = '';
      this.readStegoPass = '';
      this.emvPublicResult = (tag && tag.emv && tag.emv.last_public_result) ? tag.emv.last_public_result : null;
      this.felicaServiceResult = (tag && tag.felica && tag.felica.last_service_result) ? tag.felica.last_service_result : null;
      if (tag && tag.ev1_counters) this.ev1Counters = tag.ev1_counters;
      if (tag && tag.tamper_status) this.tamperResult = tag.tamper_status;
      this.expandedRecords = {};
      this.editPageNum = null;
      this.editMifareBlock = null;
      this.editFelicaBlock = null;
      this.editPageHex = '';
      this.tagDiff = null;
      this.rfTraceFilter = '';
      if (!this.keyScanRunning) {
        this.keyScanProgress = null;
        this.keyScanResult = null;
      }
      this.inspectPinned = false;
      this.inspectActiveKey = '';
      this._structuredCacheKey = '';
      this._structuredCacheSections = [];
      this._initDefaultInspector(tag);
      if (tag && tag.user_bytes) {
        this.targetCapacity = tag.user_bytes;
        this.updateNdefSize();
      }
      return tag;
    },

    clearReadTab() {
      activeBundleBytes = null;
      this.importedBundle = null;
      this.bundleSearch = '';
      this.lastTag = null;
      this.detectingTag = null;
      this.inspected = null;
      this._lastInspectedPage = null;
      this._lastInspectedByte = null;
      this.inspectPinned = false;
      this.inspectActiveKey = '';
      this._structuredCacheKey = '';
      this._structuredCacheSections = [];
      this.multiTargets = [];
      this.tagDiff = null;
      this.emvPublicResult = null;
      this.felicaServiceResult = null;
      this.readStegoDecrypted = '';
      this.readStegoPass = '';
      this.expandedRecords = {};
      this.editPageNum = null;
      this.editMifareBlock = null;
      this.editFelicaBlock = null;
      this.editPageHex = '';
      if (!this.keyScanRunning) {
        this.keyScanProgress = null;
        this.keyScanResult = null;
      }
      this.showKeyVaultPanel = false;
      this.showDecryptedPages = false;
      this.memViewPlaintext = false;
      tags.lastReadTag = null;
      this.notify('Read page cleared - ready to scan a fresh card', 'info');
    },

    async readTag(silent = false) {
      if (!this.connected) return null;
      await this._stopEmuIfRunning();
      if (!silent) this.busy = true;
      try {
        const tag = await tags.readTag({
          passwordHex: this.readPassword,
          ulcKeyHex: (this.ulcForm.activeForReadWrite && this.ulcForm.mode !== 'ulaes') ? this.ulcForm.keyHex : '',
          ntag224KeyHex: this.activeNtag224KeyHex(),
          customKeys: this.customKeys,
          timeoutMs: silent ? 1500 : 8000,
          resetRf: !silent,
          onDetected: (det, coTargets) => {
            this.detectingTag = det;
            if (Array.isArray(coTargets) && coTargets.length > 1) {
              this.multiTargets = coTargets;
            }
          },
          onProgress: (prog) => {
            if (this.detectingTag) this.detectingTag = { ...this.detectingTag, progress: prog };
          },
        });
        const nextMulti = (tag.co_detected_targets && tag.co_detected_targets.length > 1) ? tag.co_detected_targets : [];
        this._activateReadTag(tag, { multiTargets: nextMulti });
        if (!silent) {
          const extra = tag.mifare
            ? `${tag.mifare.unlocked_sectors}/${tag.mifare.total_sectors} sectors unlocked, ${tag.records.length} record${tag.records.length === 1 ? '' : 's'}`
            : `${tag.records.length} record${tag.records.length === 1 ? '' : 's'}`;
          const multiNote = this.multiTargets.length > 1 ? ` · ${this.multiTargets.length} tags on coil!` : '';
          this.notify(`Read ${tag.chip} (${extra}${multiNote})`);
        }
        return tag;
      } catch (e) {
        if (!silent) this.notify(e.message, 'err');
        return null;
      } finally {
        this.detectingTag = null;
        if (!silent) this.busy = false;
      }
    },

    toggleRecordExpand(idx) {
      this.expandedRecords[idx] = !this.expandedRecords[idx];
    },

    recordDetailRows(r) {
      const rows = [];
      const add = (k, v) => { if (v !== undefined && v !== null && String(v).trim() !== '') rows.push([k, String(v)]); };
      if (r.kind === 'text') { add('Text', r.text); add('Language', r.lang); add('Encoding', r.encoding); }
      else if (r.kind === 'uri') { add('Full URI', r.full_uri || ((r.prefix || '') + (r.uri || ''))); add('Prefix', r.prefix || '(none)'); }
      else if (r.kind === 'smart_poster') {
        add('Title', r.title);
        if (r.titles && r.titles.length > 1) add('All Titles', r.titles.map((t) => `[${t.lang}] ${t.text}`).join(' | '));
        add('URL', r.uri); add('Language', r.lang); add('Action', r.action); add('Size (B)', r.size); add('MIME', r.mime_type); add('Icon MIME', r.icon_mime);
      }
      else if (r.kind === 'absolute_uri') { add('Full URI', r.uri); add('Payload Hex', r.payload_hex); }
      else if (r.kind === 'handover') { add('Handover Type', r.handover_type); add('Version', r.version); add('Carriers', (r.carriers || []).join(', ')); }
      else if (r.kind === 'signature') { add('Version', r.version); add('Signature Type', r.sig_type); }
      else if (r.kind === 'wifi') { add('SSID', r.ssid); add('Password', r.password); add('Auth', r.auth); add('Encryption', r.encryption); add('MAC', r.mac); }
      else if (r.kind === 'vcard') { add('Name', r.name); add('Organization', r.org); add('Title', r.title); add('Phone(s)', (r.phones && r.phones.length ? r.phones.join(', ') : r.phone)); add('Email(s)', (r.emails && r.emails.length ? r.emails.join(', ') : r.email)); add('Website', r.url); add('Address', r.address); add('Note', r.note); }
      else if (r.kind === 'calendar') { add('Title', r.title); add('Start', r.start); add('End', r.end); add('Location', r.location); add('Description', r.description); }
      else if (r.kind === 'email') { add('To', r.to); add('Subject', r.subject); add('Body', r.body); }
      else if (r.kind === 'tel') { add('Number', r.number); }
      else if (r.kind === 'sms') { add('Number', r.number); add('Message', r.body); }
      else if (r.kind === 'geo') { add('Latitude', r.lat); add('Longitude', r.lon); add('Query', r.query); }
      else if (r.kind === 'address') { add('Street Address', r.address); add('Full URI', r.full_uri); }
      else if (r.kind === 'bluetooth') { add('MAC Address', r.mac); add('Device Name', r.name); add('Class of Device', r.cod); }
      else if (r.kind === 'ble_oob') { add('BLE Address', r.mac); add('Address Type', r.addr_type); add('LE Role', r.le_role); add('Device Name', r.name); add('Security Manager TK', r.tk_hex); }
      else if (r.kind === 'facetime') { add('Mode', r.mode === 'audio' ? 'FaceTime Audio' : 'FaceTime Video'); add('Target', r.target); add('Full URI', r.full_uri); }
      else if (r.kind === 'shortcut') { add('Shortcut Name', r.name); add('Input Text', r.input); add('Full URI', r.full_uri); }
      else if (r.kind === 'crypto_uri') { add('Network', (r.network || '').toUpperCase()); add('Address', r.address); add('Amount', r.amount); add('Label', r.label); add('Full URI', r.full_uri); }
      else if (r.kind === 'social') { add('Platform', r.platform); add('Handle', r.handle); }
      else if (r.kind === 'search') { add('Engine', r.engine); add('Query', r.query); }
      else if (r.kind === 'matter') { add('Matter Payload', r.payload); add('Full URI', r.full_uri); }
      else if (r.kind === 'wifi_dpp') { add('Channel', r.channel); add('MAC', r.mac); add('Info', r.info); add('Public Key', r.pubkey); add('Full URI', r.full_uri); }
      else if (r.kind === 'totp') { add('Issuer', r.issuer); add('Account', r.account); add('Secret (Base32)', r.secret); add('Digits', r.digits); add('Period (s)', r.period); add('Full URI', r.full_uri); }
      else if (r.kind === 'windows_launch') { add('Platform', r.platform); add('App ID', r.app_id); add('Arguments', r.args); }
      else if (r.kind === 'ndpp') { add('Product', r.product); add('GTIN', r.gtin); add('Serial', r.serial); add('Materials', r.materials); add('URL', r.url); add('Notes', r.notes); }
      else if (r.kind === 'aar') { add('Android Package', r.package); }
      else if (r.kind === 'mime') {
        const ft = detectFilamentTag({ records: [r] });
        if (ft && Array.isArray(ft.details)) {
          for (const [fk, fv] of ft.details) add(fk, fv);
        }
        add('MIME Type', r.mime_type);
        add('Payload', r.payload);
      }
      else if (r.kind === 'external') { add('External Type', r.ext_type); add('Payload', r.payload); }
      else if (r.kind === 'f532_crypto') {
        add('Card Type', r.card_type_label || r.card_type);
        add('Algorithm', r.alg_label || r.alg);
        add('Key ID', r.key_id);
        add('Password Protected', r.password_protected ? 'Yes (PBKDF2 + AES-256-GCM)' : 'No');
        add('Label', r.label);
        add('Data Size', `${r.data_len ?? 0} bytes`);
        add('Data Hex', r.data_hex);
      }
      else { add('TNF', r.tnf_name || r.tnf); add('Type', r.type_str); add('Payload Hex', r.payload_hex); }
      if (r.id) add('Record ID', r.id);
      return rows;
    },

    structuredMemorySections(tag) {
      if (!tag) return [];
      if ((tag.pages && tag.pages.length) || (tag.sectors && tag.sectors.length)) return [];
      const svcCount = tag.felica && tag.felica.services ? Object.keys(tag.felica.services).length : 0;
      const lastSvcLen = tag.felica && tag.felica.last_service_result && Array.isArray(tag.felica.last_service_result.blocks)
        ? tag.felica.last_service_result.blocks.length : 0;
      const fsHex = tag.desfire && tag.desfire.ntag424 && tag.desfire.ntag424.ndefFileSettings
        ? (tag.desfire.ntag424.ndefFileSettings.rawHex || '') : '';
      const dfSig = tag.desfire
        ? `${tag.desfire.versionHex || ''}:${tag.desfire.ttStatus?.rawHex || ''}:${(tag.desfire.apps || tag.desfire.applications || []).length}`
        : '';
      const scSig = tag.security_card
        ? [
            tag.security_card.cepas?.purseHex || '',
            tag.security_card.cipurse?.ef2ff7Hex || tag.security_card.cipurse?.fciHex || '',
            tag.security_card.tmoney?.fciHex || tag.security_card.tmoney?.balanceHex || '',
            tag.security_card.apple_vas?.fciHex || '',
            tag.security_card.smart_tap?.fciHex || '',
            tag.security_card.seos?.fciHex || '',
          ].join(':')
        : '';
      const key = `${tag.uid_compact || ''}|${tag.family || ''}|${tag.atqa || ''}|${tag.sak || ''}|${tag.ats_hex || ''}|${tag.atqb_hex || ''}|${tag.attrib_hex || ''}|${tag.iso15693?.data_hex || ''}|${tag.iso15693?.security_status_hex || ''}|${tag.cc_hex || ''}|${tag.ndef_hex || ''}|${fsHex}|${dfSig}|${scSig}|${tag.felica?.attribute_block_hex || ''}|${tag.felica?.ndef_blocks?.length || 0}|${svcCount}|${lastSvcLen}`;
      if (this._structuredCacheKey !== key) {
        this._structuredCacheKey = key;
        this._structuredCacheSections = buildStructuredMemorySections(tag);
      }
      return this._structuredCacheSections;
    },

    hasMemoryExplorer(tag) {
      if (!tag) return false;
      if (Array.isArray(tag.pages) && tag.pages.length > 0) return true;
      if (Array.isArray(tag.sectors) && tag.sectors.length > 0) return true;
      return this.structuredMemorySections(tag).length > 0;
    },

    memoryExplorerMode(tag) {
      if (!tag) return 'none';
      if (Array.isArray(tag.pages) && tag.pages.length > 0) return 'pages';
      if (Array.isArray(tag.sectors) && tag.sectors.length > 0) return 'sectors';
      const secs = this.structuredMemorySections(tag);
      if (!secs.length) return 'none';
      if (secs[0].platform === 'type3') return 'type3';
      if (secs[0].platform === 'p2p_snep') return 'p2p_snep';
      if (secs[0].platform === 'rf_trace') return 'rf_trace';
      if (secs[0].platform === 'layer3') return 'layer3';
      if (secs[0].platform === 'type5') return 'type5';
      return 'type4';
    },

    filteredRfTracePackets() {
      const pkts = this.lastTag?.rf_trace?.packets;
      if (!Array.isArray(pkts) || !pkts.length) return [];
      const q = String(this.rfTraceFilter || '').trim().toLowerCase();
      if (!q) return pkts;
      return pkts.filter((p) =>
        String(p.index).includes(q)
        || (p.direction && p.direction.toLowerCase().includes(q))
        || (p.layer && p.layer.toLowerCase().includes(q))
        || (p.hex && p.hex.toLowerCase().includes(q))
        || (p.annotation && p.annotation.toLowerCase().includes(q))
      );
    },

    exportRfTracePcap() {
      if (!this.lastTag || !this.lastTag.rf_trace) return;
      const pcapBytes = buildPcapFromRfTrace(this.lastTag.rf_trace);
      const stem = String(this.lastTag.rf_trace.filename || 'rf-capture').replace(/\.[^.]+$/, '');
      this.downloadBlob(pcapBytes, `${stem}.pcap`, 'application/vnd.tcpdump.pcap');
      this.notify(`Exported ${this.lastTag.rf_trace.packetCount} RF frames to ${stem}.pcap (DLT_USER0=147)`);
    },

    inspectRfTracePacket(pktIdx = 0) {
      if (!this.lastTag || !this.lastTag.rf_trace) return;
      const rowIdx = Math.max(0, Math.min(255, Number(pktIdx) || 0));
      this.inspectStructuredMemory('t_rf_trace', rowIdx, null, true);
      const el = document.getElementById('memory-explorer-card');
      if (el && typeof el.scrollIntoView === 'function') {
        el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    },

    activeType2Mirror(tag) {
      if (!tag || tag.family !== 'type2' || !Array.isArray(tag.pages) || !tag.pages.length) return null;
      return getActiveType2MirrorLayout(tag);
    },

    type2ByteExtraClass(p, bi) {
      const key = `p:${p.page}:${bi}`;
      const pinned = this.inspectPinned && this.inspectActiveKey === key ? 'byte-pill-pinned ' : '';
      if (!this.lastTag || !p || p.region !== 'user') return pinned.trim();
      const m = this.activeType2Mirror(this.lastTag);
      if (!m) return pinned.trim();
      const userStart = (this.lastTag.pages.find((x) => x.region === 'user')?.page) ?? 4;
      const uOff = (p.page - userStart) * 4 + bi;
      if (uOff >= m.startUserOff && uOff < m.endUserOff) return `${pinned}byte-t2-mirror`;
      return pinned.trim();
    },

    pageRowWidth(tag, p = null) {
      if (p && p.hex && !p.hex.includes('--')) {
        const n = p.hex.trim().split(/\s+/).filter(Boolean).length;
        if (n > 0) return n;
      }
      const fam = String(tag?.family || '');
      if (fam === 'sr176') return 2;
      if (fam === 'picopass') return 8;
      return 4;
    },

    pageRowUnit(tag) {
      const fam = String(tag?.family || '');
      return ['st25tb', 'sr176', 'cts', 'picopass', 'cryptorf', 'type5'].includes(fam) ? 'Block' : 'Page';
    },

    pageRowTitle(p) {
      const stride = this.pageRowWidth(this.lastTag, p);
      const unit = this.pageRowUnit(this.lastTag);
      const startOff = p.page * stride;
      const endOff = startOff + stride - 1;
      return `Click to pin ${unit} ${p.page} (card byte offset ${startOff}..${endOff}) in the Inspector.`;
    },

    type2ByteTooltip(p, bi, bHex) {
      const stride = this.pageRowWidth(this.lastTag, p);
      const unit = this.pageRowUnit(this.lastTag);
      const absByte = p.page * stride + bi;
      if (this.lastTag && p.region === 'user' && p.page < 255) {
        const userStart = (this.lastTag.pages.find((x) => x.region === 'user')?.page) ?? 4;
        const uOff = (p.page - userStart) * stride + bi;
        const m = this.activeType2Mirror(this.lastTag);
        const mNote = (m && uOff >= m.startUserOff && uOff < m.endUserOff) ? ` · Active CFG0 ${m.modeLabel}` : '';
        return `${unit} ${p.page} Byte ${bi} · User +${uOff} (0x${uOff.toString(16).toUpperCase().padStart(2, '0')}) = 0x${bHex}${mNote} (click to pin)`;
      }
      return `${unit} ${p.page} Byte ${bi} · Card +${absByte} (0x${absByte.toString(16).toUpperCase().padStart(2, '0')}) = 0x${bHex} (click to pin)`;
    },

    inspectType2(pageNum, byteIdx = null, forcePin = false) {
      if (!this.lastTag) return;
      if (this.inspectPinned && !forcePin) return;
      if (forcePin) {
        this.inspectPinned = true;
        this.inspectActiveKey = byteIdx !== null ? `p:${pageNum}:${byteIdx}` : `p:${pageNum}`;
      }
      this._lastInspectedPage = pageNum;
      this._lastInspectedByte = byteIdx;
      this.inspected = describeType2Byte(this.lastTag, pageNum, byteIdx, { viewPlaintext: this.memViewPlaintext });
    },

    toggleMemViewPlaintext() {
      this.memViewPlaintext = !this.memViewPlaintext;
      this.editPageNum = null;
      this.editMifareBlock = null;
      this.editFelicaBlock = null;
      if (this.lastTag && this.lastTag.pages && this.lastTag.pages.length) {
        const pg = typeof this._lastInspectedPage === 'number'
          ? this._lastInspectedPage
          : (this.lastTag.family === 'type1' ? 0 : 3);
        const bi = this._lastInspectedByte !== undefined ? this._lastInspectedByte : 0;
        this.inspected = describeType2Byte(this.lastTag, pg, bi, { viewPlaintext: this.memViewPlaintext });
      }
    },

    displayType2Pages(tag) {
      if (!tag || !Array.isArray(tag.pages)) return [];
      if (this.memViewPlaintext && tag.decrypted_data && Array.isArray(tag.decrypted_data.plain_pages) && tag.decrypted_data.plain_pages.length === tag.pages.length) {
        return tag.decrypted_data.plain_pages;
      }
      return tag.pages;
    },

    type2PageRole(p) {
      if (!this.lastTag || !p) return '';
      return describeType2PageRole(this.lastTag, p.page, p.region);
    },

    mifareBlockRole(s, b) {
      if (!this.lastTag || !s || !b) return '';
      return describeMifareBlockRole(this.lastTag, s.sector, b.block, Boolean(b.is_trailer));
    },

    inspectMifare(secNum, blkNum, byteIdx = null, forcePin = false) {
      if (!this.lastTag) return;
      if (this.inspectPinned && !forcePin) return;
      if (forcePin) {
        this.inspectPinned = true;
        this.inspectActiveKey = byteIdx !== null ? `m:${blkNum}:${byteIdx}` : `m:${blkNum}`;
      }
      this.inspected = describeMifareClassicByte(this.lastTag, secNum, blkNum, byteIdx);
    },

    inspectStructuredMemory(sectionId, rowIdx, byteIdx = null, forcePin = false) {
      if (!this.lastTag) return;
      if (this.inspectPinned && !forcePin) return;
      if (forcePin) {
        this.inspectPinned = true;
        this.inspectActiveKey = byteIdx !== null ? `s:${sectionId}:${rowIdx}:${byteIdx}` : `s:${sectionId}:${rowIdx}`;
      }
      this.inspected = describeStructuredMemoryByte(this.lastTag, sectionId, rowIdx, byteIdx);
    },

    inspectNtag424FileOffset(fileOffset, forcePin = true) {
      if (!this.lastTag || !Number.isInteger(fileOffset) || fileOffset < 0) return;
      const rIdx = Math.floor(fileOffset / 16);
      const bIdx = fileOffset % 16;
      this.inspectStructuredMemory('t4_ndef', rIdx, bIdx, forcePin);
      const el = document.getElementById('memory-explorer-card');
      if (el && typeof el.scrollIntoView === 'function') {
        el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    },

    inspectNtag424SdmStart() {
      const fs = this.lastTag?.desfire?.ntag424?.ndefFileSettings;
      if (!fs) return;
      if (fs.sdmEnabled && fs.sdm) {
        const off = fs.sdm.piccDataOffset ?? fs.sdm.uidOffset ?? fs.sdm.ctrOffset ?? fs.sdm.sdmMacOffset ?? 0;
        this.inspectNtag424FileOffset(off, true);
      } else {
        this.inspectStructuredMemory('t4_fsettings', 0, 2, true);
        const el = document.getElementById('memory-explorer-card');
        if (el && typeof el.scrollIntoView === 'function') {
          el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }
      }
    },

    inspectDesfireExplorer() {
      const secs = this.structuredMemorySections(this.lastTag);
      if (!secs.length) return;
      this.inspectStructuredMemory(secs[0].id, 0, 0, true);
      const el = document.getElementById('memory-explorer-card');
      if (el && typeof el.scrollIntoView === 'function') {
        el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    },

    canInlineEditPage(tag, p) {
      if (!tag || !p || this.memViewPlaintext || p.region !== 'user') return false;
      const fam = String(tag.family || '');
      if (fam === 'type2') return p.page >= 4;
      if (fam === 'type1') return p.page >= 4 && p.page <= 29;
      if (fam === 'st25tb') return p.page >= 7 && p.page < 255;
      if (fam === 'sr176') return p.page >= 4 && p.page <= 14;
      if (fam === 'cts') return p.page >= 2;
      if (fam === 'picopass') return p.page >= 6;
      if (fam === 'cryptorf') return p.page >= 0 && p.page < 64;
      return false;
    },

    inlineEditTooltip(tag, p) {
      if (this.multiTargets && this.multiTargets.length > 1) {
        return 'Direct block/page writes are disabled while 2+ tags are co-detected on the reader coil to prevent writing to the wrong target.';
      }
      const fam = String(tag?.family || 'type2');
      const widthMap = { type1: '4-byte Type 1 (Topaz/Jewel) user row', sr176: '2-byte SR176 block', picopass: '8-byte PicoPass block', st25tb: '4-byte ST25TB EEPROM block', cts: '4-byte ASK CTS word-pair', cryptorf: '4-byte CryptoRF user zone row' };
      return `Edit and write this ${widthMap[fam] || '4-byte user-memory page'} directly to the tag over PN532 with readback verification.`;
    },

    canInlineEditMifareBlock(s, b) {
      return Boolean(s && s.authed && b && b.block > 0 && !b.is_trailer);
    },

    mifareInlineEditTooltip(s, b) {
      if (this.multiTargets && this.multiTargets.length > 1) {
        return 'Direct block writes are disabled while 2+ tags are co-detected on the reader coil to prevent writing to the wrong target.';
      }
      return `Edit and write 16-byte MIFARE Classic Block ${b ? b.block : ''} (Sector ${s ? s.sector : ''}) directly using discovered Key ${s && s.key_type ? s.key_type : 'A'} (${s && s.key_a ? s.key_a : 'FFFFFFFFFFFF'}). Block 0 and Sector Trailers remain guarded in Clone & Tools.`;
    },

    async saveMifareBlockEdit(s, b) {
      if (!this.connected || this.busy || !s || !b) return;
      if (this.multiTargets && this.multiTargets.length > 1) {
        this.notify('Remove extra tags from the reader coil before writing individual blocks', 'err');
        return;
      }
      const cleanBytes = parseHex(this.editMifareHex);
      if (cleanBytes.length !== 16) {
        this.notify('MIFARE Classic block must be exactly 16 bytes (32 hex chars)', 'err');
        return;
      }
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        await tags.writeMifareBlock(b.block, fmtHex(cleanBytes), {
          keyHex: s.key_a || 'FFFFFFFFFFFF',
          keyType: s.key_type || 'A',
          allowTrailer: false,
        });
        b.hex = fmtHex(cleanBytes);
        b.ascii = Array.from(cleanBytes, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('');
        b.value_block = decodeValueBlock(cleanBytes);
        this.editMifareBlock = null;
        this.notify(`Updated MIFARE Classic Block ${b.block} (Sector ${s.sector})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    canInlineEditStructuredRow(sec, row) {
      return Boolean(sec && sec.id === 't3_ndef' && row && !row.isAib && Number.isInteger(row.blockNum) && row.blockNum >= 1 && row.blockNum <= 13);
    },

    felicaInlineEditTooltip(row) {
      if (this.multiTargets && this.multiTargets.length > 1) {
        return 'Direct block writes are disabled while 2+ tags are co-detected on the reader coil to prevent writing to the wrong target.';
      }
      return `Edit and write 16-byte Type 3 FeliCa Block ${row ? row.blockNum : ''} via Update Without Encryption (0x08, Service 0x0009). Block 0 (AIB) remains protected.`;
    },

    async saveFelicaBlockEdit(sec, row) {
      if (!this.connected || this.busy || !sec || !row) return;
      if (this.multiTargets && this.multiTargets.length > 1) {
        this.notify('Remove extra tags from the reader coil before writing individual blocks', 'err');
        return;
      }
      const cleanBytes = parseHex(this.editFelicaHex);
      if (cleanBytes.length !== 16) {
        this.notify('Type 3 (FeliCa) block must be exactly 16 bytes (32 hex chars)', 'err');
        return;
      }
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        await tags.writeSinglePage(row.blockNum, fmtHex(cleanBytes), { family: 'type3' });
        if (this.lastTag && this.lastTag.felica && Array.isArray(this.lastTag.felica.ndef_blocks)) {
          const targetBlk = this.lastTag.felica.ndef_blocks.find((x, idx) => (x.block ?? (idx + 1)) === row.blockNum);
          if (targetBlk) targetBlk.hex = fmtHex(cleanBytes);
        }
        this.editFelicaBlock = null;
        this.notify(`Updated Type 3 FeliCa Block ${row.blockNum}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    startByteEdit(hexStr) {
      const cells = this.hexBytes(hexStr).map((h) => h.toUpperCase());
      this.editByteCells = [...cells];
      this.editByteOrig = [...cells];
      return cells.join(' ');
    },

    byteCellClass(bi) {
      const val = String(this.editByteCells[bi] ?? '').toUpperCase();
      if (!/^[0-9A-F]{2}$/.test(val)) return 'byte-edit-pill-invalid';
      if (val !== String(this.editByteOrig[bi] ?? '').toUpperCase()) return 'byte-edit-pill-changed';
      return '';
    },

    onByteCellInput(bi, ev, targetProp) {
      const clean = String(ev.target.value || '').replace(/[^0-9a-fA-F]/g, '').toUpperCase().slice(0, 2);
      ev.target.value = clean;
      this.editByteCells[bi] = clean;
      this[targetProp] = this.editByteCells.join(' ');
      if (clean.length === 2) {
        const next = ev.target.nextElementSibling;
        if (next && next.tagName === 'INPUT') { next.focus(); next.select(); }
      }
    },

    onByteCellKeydown(bi, ev) {
      if (ev.key === 'Backspace' && !ev.target.value) {
        const prev = ev.target.previousElementSibling;
        if (prev && prev.tagName === 'INPUT') { ev.preventDefault(); prev.focus(); prev.select(); }
      } else if (ev.key === 'ArrowLeft' && ev.target.selectionStart === 0) {
        const prev = ev.target.previousElementSibling;
        if (prev && prev.tagName === 'INPUT') { ev.preventDefault(); prev.focus(); prev.select(); }
      } else if (ev.key === 'ArrowRight' && ev.target.selectionEnd === ev.target.value.length) {
        const next = ev.target.nextElementSibling;
        if (next && next.tagName === 'INPUT') { ev.preventDefault(); next.focus(); next.select(); }
      }
    },

    onByteCellPaste(bi, ev, targetProp) {
      const text = (ev.clipboardData && ev.clipboardData.getData('text')) || '';
      const hex = text.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
      if (!hex) return;
      ev.preventDefault();
      let idx = bi;
      for (let i = 0; i < hex.length && idx < this.editByteCells.length; i += 2) {
        const pair = hex.slice(i, i + 2);
        if (pair.length) this.editByteCells[idx++] = pair.padEnd(2, '0');
      }
      this[targetProp] = this.editByteCells.join(' ');
    },

    editByteAsciiPreview() {
      return this.editByteCells.map((h) => {
        if (!/^[0-9A-F]{2}$/.test(String(h || ''))) return '?';
        const n = parseInt(h, 16);
        return (n >= 32 && n < 127) ? String.fromCharCode(n) : '.';
      }).join('');
    },

    hexBytes(hexStr) {
      if (!hexStr || hexStr.includes('--')) return [];
      return hexStr.trim().split(/\s+/);
    },

    async toggleAutoRead() {
      if (!this.autoRead) return;
      if (this._autoReadActive) return;
      this._autoReadActive = true;
      let failedPresentKey = '';
      let idleTicks = 0;
      let holdTicks = 0;
      let cardHeldOnCoil = false;
      let secondaryIdx = 0;
      let singleWhileMultiTicks = 0;
      const secondaryBrTys = [0x01, 0x02, 0x03, 0x04];
      const prevRetries = Number.isInteger(driver.passiveActivationRetries) ? driver.passiveActivationRetries : 0x20;
      const coldWake = async () => {
        try { await driver.setRfField(false, false, { quiet: true }); await sleep(25); } catch {}
        finally { await driver.setRfField(true, false, { quiet: true }).catch(() => {}); }
        await sleep(10);
      };
      try {
        while (this.autoRead && this.connected) {
          let loopDelayMs = 35;
          if (!this.busy && !emulator.running && !this._hasActiveBackgroundLoop()) {
            try {
              let found = [];
              const multiActive = this.multiTargets.length > 1;
              // Only probe MaxTg=2 + cold RF wake when a card is ALREADY held on the coil
              // (to co-detect a newly stacked 2nd card or recover when 1 of 2 stacked cards leaves).
              // While the coil is empty, keep RF carrier steady and poll MaxTg=1 @ MxRty=0x01 (~10ms).
              const probeMulti = multiActive || (cardHeldOnCoil && (holdTicks === 0 || holdTicks % 5 === 0));
              if (cardHeldOnCoil && !multiActive && (holdTicks === 0 || holdTicks % 5 === 0)) {
                await coldWake();
              }
              await driver.ensurePassiveRetries(probeMulti ? 0x03 : 0x01, { quiet: true });
              try {
                found = await driver.inListPassiveTarget(
                  probeMulti ? 2 : 1,
                  0x00,
                  new Uint8Array(0),
                  probeMulti ? 260 : 160,
                  { quiet: true, quietEmpty: true, quietTimeout: true },
                );
              } catch {}

              // If 2 tags were previously on the coil and fewer than 2 responded (either because
              // the currently viewed tag is still in ACTIVE/HALT after a read, or because one tag was removed),
              // run an immediate cold RF wake whenever the currently displayed tag is missing from `found`
              // so we never falsely switch away from a tag that is still sitting on the coil.
              if (multiActive && found.length < 2) {
                singleWhileMultiTicks++;
                const showingUid = this.lastTag ? this.lastTag.uid_compact : '';
                const showingMissing = Boolean(showingUid)
                  && !found.some((x) => fmtHex(x.uid).replace(/\s+/g, '') === showingUid);
                if (found.length === 0 || showingMissing || singleWhileMultiTicks >= 2) {
                  singleWhileMultiTicks = 0;
                  await coldWake();
                  await driver.ensurePassiveRetries(0x03, { quiet: true });
                  try {
                    found = await driver.inListPassiveTarget(2, 0x00, new Uint8Array(0), 260, {
                      quiet: true,
                      quietEmpty: true,
                      quietTimeout: true,
                    });
                  } catch {}
                  if (found.length < 2) {
                    this.multiTargets = [];
                  }
                }
              } else {
                singleWhileMultiTicks = 0;
              }

              // Interleave ONE secondary modulation (FeliCa 212k/424k, Type B, Jewel/Topaz) every 2nd empty tick
              // so Type-A detection stays under ~50ms continuously without any 1.2-second multi-protocol stall.
              if (!found.length && !cardHeldOnCoil && idleTicks % 2 === 1) {
                const secBrTy = secondaryBrTys[secondaryIdx++ % secondaryBrTys.length];
                await driver.ensurePassiveRetries(0x01, { quiet: true });
                try {
                  found = await driver.inListPassiveTarget(1, secBrTy, new Uint8Array(0), 120, {
                    quiet: true,
                    quietEmpty: true,
                    quietTimeout: true,
                  });
                } catch {}
              }

              if (!found.length) {
                failedPresentKey = '';
                cardHeldOnCoil = false;
                holdTicks = 0;
                idleTicks++;
              } else {
                idleTicks = 0;
                const wasHeld = cardHeldOnCoil;
                cardHeldOnCoil = true;
                holdTicks = wasHeld ? (holdTicks + 1) : 0;
                loopDelayMs = 150;

                const uids = found.map((x) => fmtHex(x.uid).replace(/\s+/g, ''));
                const presentKey = [...uids].sort().join(',');
                const coTargets = found.length > 1
                  ? found.map((x) => ({
                    tg: x.tg,
                    protocol: x.protocol || 'ISO14443-A',
                    uid: fmtHex(x.uid),
                    uid_compact: fmtHex(x.uid).replace(/\s+/g, ''),
                    atqa: fmtHex(x.atqa),
                    sak: `0x${(x.sak ?? 0).toString(16).toUpperCase().padStart(2, '0')}`,
                  })).sort((a, b) => a.uid_compact.localeCompare(b.uid_compact))
                  : [];
                if (coTargets.length > 1) {
                  this.multiTargets = coTargets;
                }
                const alreadyShowing = this.lastTag && uids.includes(this.lastTag.uid_compact);
                if (alreadyShowing) {
                  failedPresentKey = '';
                } else if (presentKey !== failedPresentKey || !this.lastTag) {
                  try {
                    const t = await tags.readTag({
                      passwordHex: this.readPassword,
                      ulcKeyHex: (this.ulcForm.activeForReadWrite && this.ulcForm.mode !== 'ulaes') ? this.ulcForm.keyHex : '',
                      ntag224KeyHex: this.activeNtag224KeyHex(),
                      customKeys: this.customKeys,
                      preselectedTargets: found,
                      onDetected: (det) => {
                        this.detectingTag = det;
                      },
                      onProgress: (prog) => {
                        if (this.detectingTag) this.detectingTag = { ...this.detectingTag, progress: prog };
                      },
                    });
                    if (t) {
                      failedPresentKey = '';
                      holdTicks = 0; // Trigger stacked-card co-detection check on the next holding tick
                      loopDelayMs = 20;
                      this._activateReadTag(t, { multiTargets: coTargets.length > 1 ? coTargets : [] });
                      const multiNote = this.multiTargets.length > 1 ? ` · ${this.multiTargets.length} tags on coil!` : '';
                      this.notify(`Auto-read ${t.chip} (${t.uid}${multiNote})`, 'info');
                    } else {
                      failedPresentKey = presentKey;
                    }
                  } finally {
                    this.detectingTag = null;
                  }
                }
              }
            } catch {
              this.detectingTag = null;
              failedPresentKey = '';
            }
          } else {
            loopDelayMs = 100;
          }
          await sleep(loopDelayMs);
        }
      } finally {
        this.detectingTag = null;
        await driver.ensurePassiveRetries(prevRetries, { quiet: true }).catch(() => {});
        this._autoReadActive = false;
      }
    },

    async savePageEdit(page) {
      if (!this.connected || this.busy) return;
      if (this.multiTargets && this.multiTargets.length > 1) {
        this.notify('Remove extra tags from the reader coil before writing individual pages/blocks', 'err');
        return;
      }
      const fam = String(this.lastTag?.family || 'type2');
      const isRawThru = ['st25tb', 'sr176', 'cts', 'picopass', 'cryptorf'].includes(fam);
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        await tags.writeSinglePage(page, this.editPageHex, {
          passwordHex: this.readPassword,
          ulcKeyHex: (this.ulcForm.activeForReadWrite && this.ulcForm.mode !== 'ulaes') ? this.ulcForm.keyHex : '',
          ntag224KeyHex: this.activeNtag224KeyHex({ forWrite: true }),
          family: fam,
          picopassMacHex: this.thruForm.picopassMacHex || '',
        });
        this.editPageNum = null;
      this.editMifareBlock = null;
      this.editFelicaBlock = null;
        this.notify(`Updated ${isRawThru ? (fam.toUpperCase() + ' block') : 'page'} ${page}`);
        if (isRawThru) {
          const refreshed = await tags.readThruTag(fam, {
            debitKeyHex: this.thruForm.picopassKeyHex,
            maxBlocks: Number(this.thruForm.maxBlocks) || 32,
          });
          this._activateReadTag(refreshed, { pauseAutoRead: true });
        } else {
          await this.readTag(true);
        }
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    pinForCompare() {
      if (!this.lastTag) return;
      this.compareTag = importTagJson(exportTagJson(this.lastTag));
      this.tagDiff = null;
      this.notify(`Pinned ${this.compareTag.uid} for comparison - scan another tag and click Diff`, 'info');
    },

    runTagDiff() {
      if (!this.compareTag || !this.lastTag) return;
      this.tagDiff = diffTags(this.compareTag, this.lastTag);
    },

    loadTagToWrite() {
      if (!this.lastTag) return;
      this.writeRecords = (this.lastTag.records || []).map((r) => ({ ...r, _uid: this._recSeq++ }));
      const hasLockTlv = Boolean(this.lastTag.tlv_layout && this.lastTag.tlv_layout.has_lock_control);
      const srcLockHex = hasLockTlv ? (this.lastTag.tlv_layout.lock_control_hex || '') : '';
      this._syncLockTlvStateFromSource(hasLockTlv, srcLockHex, hasLockTlv ? (this.lastTag.chip || '') : '');
      this.tab = 'write';
      this.updateNdefSize();
      const lockNote = hasLockTlv ? ` · preserved Lock Control TLV (${this.writeLockTlvHex})` : '';
      this.notify(`Loaded ${this.writeRecords.length} record(s) into Write tab${lockNote}`, 'info');
    },

    recordMeta(kindOrRec) {
      let kind = kindOrRec;
      if (kindOrRec && typeof kindOrRec === 'object') {
        kind = (kindOrRec.kind === 'mime' && detectFilamentTag({ records: [kindOrRec] })) ? 'filament' : kindOrRec.kind;
      }
      return this.recordTypes.find((t) => t.kind === kind) || { icon: '🧱', label: kind || 'Raw', hint: '' };
    },

    recordReadSummary(r) {
      if (r && r.kind === 'mime') {
        const ft = detectFilamentTag({ records: [r] });
        if (ft && ft.summary) return ft.summary;
      }
      return (r && r.summary) || '';
    },

    recordDoc(kind) {
      return (RECORD_DOCS[kind] && RECORD_DOCS[kind].summary) || '';
    },

    fieldTip(kind, field) {
      if (field === 'id') return COMMON_FIELD_DOCS.id;
      return (RECORD_DOCS[kind] && RECORD_DOCS[kind].fields && RECORD_DOCS[kind].fields[field]) || '';
    },

    tnfDoc(tnf) {
      return TNF_DOCS[Number(tnf)] || `TNF 0x0${tnf}`;
    },

    chipDoc(tag) {
      if (!tag) return '';
      const c = String(tag.chip || '');
      if (c && CHIP_DOCS[c]) return CHIP_DOCS[c];
      if (tag.security_card && tag.security_card.fido2) {
        return `${c}: ${CHIP_DOCS['FIDO2 / YubiKey Security Key']}`;
      }
      if (tag.family === 'rf_trace' || c.startsWith('RF Trace:')) return TAG_FAMILY_DOCS.rf_trace;
      if (tag.family === 'type5' || c.includes('SLIX') || c.includes('15693')) return CHIP_DOCS['ISO 15693 (Type 5)'] || TAG_FAMILY_DOCS.type5;
      if (c.startsWith('MIFARE DESFire EV3')) return CHIP_DOCS['MIFARE DESFire EV3'] || TAG_FAMILY_DOCS.desfire;
      if (c.startsWith('MIFARE DESFire EV2')) return CHIP_DOCS['MIFARE DESFire EV2'] || TAG_FAMILY_DOCS.desfire;
      if (c.startsWith('MIFARE DESFire EV1')) return CHIP_DOCS['MIFARE DESFire EV1'] || TAG_FAMILY_DOCS.desfire;
      if (c.startsWith('MIFARE DESFire Light')) return CHIP_DOCS['MIFARE DESFire Light'] || TAG_FAMILY_DOCS.desfire;
      if (c.includes('MF3ICD40')) return CHIP_DOCS['MIFARE DESFire (MF3ICD40)'] || TAG_FAMILY_DOCS.desfire;
      if (c.startsWith('MIFARE Plus')) {
        return 'NXP MIFARE Plus (SL0 / SL1 / SL2 / SL3, ISO 14443-A / ISO 14443-4A, 2KB or 4KB): Drop-in Crypto1-to-AES-128 migration smartcard audited across Security Levels SL0-SL3.';
      }
      if (c.startsWith('ASK CTS')) return CHIP_DOCS['ASK CTS C-Ticket'] || TAG_FAMILY_DOCS.cts;
      if (c.startsWith('HID iCLASS') || c.startsWith('HID PicoPass')) return TAG_FAMILY_DOCS.picopass;
      if (c.startsWith('ST25TB') || c.startsWith('SRI')) return TAG_FAMILY_DOCS.st25tb;
      if (c.startsWith('Innovatron ISO 14443-B')) return TAG_FAMILY_DOCS.b_prime;
      if (tag.desfire) return TAG_FAMILY_DOCS.desfire;
      return TAG_FAMILY_DOCS[tag.family] || TAG_FAMILY_DOCS.type4;
    },

    canExportFlipper(tag) {
      return canExportFlipperNfc(tag);
    },

    recordPreview(r) {
      if (r.kind === 'text') return `[${r.lang || 'en'}] ${r.text || ''}`;
      if (r.kind === 'uri') return (r.prefix || '') + (r.uri || '');
      if (r.kind === 'wifi') return `SSID: ${r.ssid || ''} (${r.auth || 'wpa2_personal'})`;
      if (r.kind === 'vcard') return `${r.name || ''} ${r.email || r.phone || ''}`.trim();
      if (r.kind === 'calendar') return `${r.title || ''} (${r.start || ''})`;
      if (r.kind === 'smart_poster') return `${r.title || ''} - ${r.uri || ''}`;
      if (r.kind === 'email') return `mailto:${r.to || ''}`;
      if (r.kind === 'tel') return `tel:${r.number || ''}`;
      if (r.kind === 'sms') return `sms:${r.number || ''} ${r.body || ''}`;
      if (r.kind === 'geo') return `geo:${r.lat || ''},${r.lon || ''}`;
      if (r.kind === 'address') return `Address: ${r.address || ''}`;
      if (r.kind === 'bluetooth') return `${r.name || 'BT'} (${r.mac || ''})`;
      if (r.kind === 'ble_oob') return `${r.name || 'BLE'} (${r.mac || ''}, ${r.addr_type || 'public'})`;
      if (r.kind === 'social') return `${r.platform || 'social'}: ${r.handle || ''}`;
      if (r.kind === 'facetime') return `${r.mode === 'audio' ? 'facetime-audio://' : 'facetime://'}${r.target || ''}`;
      if (r.kind === 'shortcut') return `Shortcut: ${r.name || ''}${r.input ? ` (${r.input})` : ''}`;
      if (r.kind === 'crypto_uri') return `${(r.network || 'bitcoin').toUpperCase()}: ${r.address || ''}${r.amount ? ` (${r.amount})` : ''}`;
      if (r.kind === 'search') return `Search (${r.engine || 'google'}): ${r.query || ''}`;
      if (r.kind === 'matter') return `Matter: ${r.payload || ''}`;
      if (r.kind === 'wifi_dpp') return `Wi-Fi DPP${r.mac ? ' (' + r.mac + ')' : ''}`;
      if (r.kind === 'totp') return `TOTP: ${r.issuer ? r.issuer + ':' : ''}${r.account || ''}`;
      if (r.kind === 'windows_launch') return `WinApp: ${r.app_id || ''}`;
      if (r.kind === 'ndpp') return `DPP: ${r.product || r.gtin || 'Product Passport'}`;
      if (r.kind === 'handover') return `Handover ${r.handover_type || 'Hs'} v${r.version || '1.3'} (${r.carrier_refs || '0'})`;
      if (r.kind === 'signature') return `Signature v${r.version || 1} (type ${r.sig_type_id || 10})`;
      if (r.kind === 'aar') return r.package || '';
      if (r.kind === 'mime') {
        const ft = detectFilamentTag({ records: [r] });
        if (ft && ft.summary) return ft.summary;
        return `${r.mime_type || ''}: ${(r.payload || '').slice(0, 60)}`;
      }
      if (r.kind === 'external') return `${r.ext_type || ''}: ${(r.payload || '').slice(0, 60)}`;
      if (r.kind === 'f532_crypto') return `${F532_CARD_TYPE_LABELS[r.card_type] || r.card_type || 'Crypto'} (${F532_ALG_LABELS[r.alg] || r.alg || ''}${r.password_protected ? ' · PWD' : ''}) · ${(r.key_id || '').slice(0, 8)}`;
      if (r.kind === 'absolute_uri') return r.uri || '';
      return `TNF=${r.tnf || 0} ${r.type_str || ''} ${r.payload_hex || ''}`;
    },

    openNewRecord(kind) {
      this.editIdx = -1;
      const defaults = {
        text: { kind: 'text', lang: 'en', encoding: 'utf-8', text: '', id: '' },
        uri: { kind: 'uri', prefix: 'https://', uri: '', id: '' },
        smart_poster: { kind: 'smart_poster', uri: 'https://', title: '', lang: 'en', action: '0', size: '', mime_type: '', icon_mime: '', icon_hex: '', icon_data_url: '', id: '' },
        wifi: { kind: 'wifi', ssid: '', password: '', auth: 'wpa2_personal', encryption: 'aes', mac: '', id: '' },
        vcard: { kind: 'vcard', name: '', org: '', title: '', phone: '', email: '', url: '', address: '', note: '', id: '' },
        calendar: { kind: 'calendar', title: '', start: '20261207T120000Z', end: '20261207T130000Z', location: '', description: '', id: '' },
        email: { kind: 'email', to: '', subject: '', body: '', id: '' },
        tel: { kind: 'tel', number: '', id: '' },
        sms: { kind: 'sms', number: '', body: '', id: '' },
        geo: { kind: 'geo', lat: '', lon: '', query: '', id: '' },
        address: { kind: 'address', address: '', id: '' },
        bluetooth: { kind: 'bluetooth', mac: '', name: '', cod: '', id: '' },
        ble_oob: { kind: 'ble_oob', mac: '', addr_type: 'public', le_role: 'peripheral_only', name: '', tk_hex: '', id: '' },
        social: { kind: 'social', platform: 'github', handle: '', id: '' },
        facetime: { kind: 'facetime', mode: 'video', target: '', id: '' },
        shortcut: { kind: 'shortcut', name: '', input: '', id: '' },
        crypto_uri: { kind: 'crypto_uri', network: 'bitcoin', address: '', amount: '', label: '', id: '' },
        search: { kind: 'search', engine: 'google', query: '', id: '' },
        totp: { kind: 'totp', issuer: '', account: '', secret: '', digits: '6', period: '30', id: '' },
        matter: { kind: 'matter', payload: 'MT:', id: '' },
        wifi_dpp: { kind: 'wifi_dpp', channel: '', mac: '', info: '', pubkey: '', id: '' },
        ndpp: { kind: 'ndpp', product: '', gtin: '', serial: '', materials: '', url: '', notes: '', id: '' },
        filament: {
          kind: 'filament', format: 'openspool', preset: 'pla_basic',
          brand: 'Generic', material: 'PLA', detailed_material: 'PLA Basic', modifier: 'Basic',
          color_hex: '#FF5500', color_name: 'Orange',
          min_temp_c: 190, max_temp_c: 230, target_temp_c: 220, bed_temp_c: 55,
          drying_temp_c: 45, drying_time_h: 8, diameter_mm: 1.75, nozzle_diameter_mm: 0.4,
          spool_weight_g: 1000, filament_length_m: 330, density_g_cm3: 1.24, sku: '', serial: '', id: '',
        },
        windows_launch: { kind: 'windows_launch', platform: 'Windows', app_id: '', args: '', id: '' },
        handover: { kind: 'handover', handover_type: 'Hs', version: '1.3', carrier_refs: '0', cps: '1', id: '' },
        signature: { kind: 'signature', version: '1', sig_type_id: '10', sig_hex: '', id: '' },
        aar: { kind: 'aar', package: '', id: '' },
        mime: { kind: 'mime', mime_type: 'application/json', payload: '', as_hex: false, id: '' },
        external: { kind: 'external', ext_type: 'example.com:custom', payload: '', as_hex: false, id: '' },
        f532_crypto: { kind: 'f532_crypto', card_type: 'encrypted_data', alg: 'ed25519', password_protected: false, key_id: '', label: '', data_hex: '', id: '' },
        absolute_uri: { kind: 'absolute_uri', uri: 'https://example.com', payload_hex: '', id: '' },
        raw: { kind: 'raw', tnf: 5, type_str: '', payload_hex: '', id: '' },
      };
      this.draft = { ...(defaults[kind] || defaults.raw) };
      this.draftShowId = Boolean(this.draft.id);
      this.modalOpen = true;
    },

    openEditRecord(idx) {
      this.editIdx = idx;
      const rec = this.writeRecords[idx];
      const ft = rec && rec.kind === 'mime' ? detectFilamentTag({ records: [rec] }) : null;
      if (ft && (ft.format === 'openspool' || ft.format === 'opentag3d')) {
        this.draft = {
          kind: 'filament',
          format: ft.format,
          preset: 'pla_basic',
          brand: ft.brand || 'Generic',
          material: ft.material || 'PLA',
          detailed_material: ft.detailed_material || ft.material || 'PLA',
          modifier: '',
          color_hex: normalizeHexColor(ft.color_hex, '#FFFFFF'),
          color_name: ft.color_name || '',
          min_temp_c: ft.min_temp_c || 190,
          max_temp_c: ft.max_temp_c || 230,
          target_temp_c: Math.round(((ft.min_temp_c || 190) + (ft.max_temp_c || 230)) / 2),
          bed_temp_c: ft.bed_temp_c || 55,
          drying_temp_c: ft.drying_temp_c || 45,
          drying_time_h: ft.drying_time_h || 8,
          diameter_mm: ft.diameter_mm || 1.75,
          nozzle_diameter_mm: ft.nozzle_diameter_mm || 0.4,
          spool_weight_g: ft.spool_weight_g || 1000,
          filament_length_m: ft.filament_length_m || 330,
          density_g_cm3: ft.density_g_cm3 || 1.24,
          sku: ft.sku || '',
          serial: ft.serial || '',
          id: rec.id || '',
        };
      } else {
        this.draft = { ...rec };
      }
      this.draftShowId = Boolean(this.draft.id);
      this.modalOpen = true;
    },

    loadFileIntoMime(ev) {
      const f = ev.target.files[0];
      if (!f) return;
      const rd = new FileReader();
      rd.onload = () => {
        const bytes = new Uint8Array(rd.result);
        this.draft.mime_type = f.type || 'application/octet-stream';
        this.draft.as_hex = true;
        this.draft.payload = fmtHex(bytes);
      };
      rd.readAsArrayBuffer(f);
    },

    loadFileIntoSmartPosterIcon(ev) {
      const f = ev.target.files[0];
      if (!f) return;
      const rd = new FileReader();
      rd.onload = () => {
        const bytes = new Uint8Array(rd.result);
        this.draft.icon_mime = f.type || 'image/png';
        this.draft.icon_hex = fmtHex(bytes);
        let bin = '';
        for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        this.draft.icon_data_url = `data:${this.draft.icon_mime};base64,${btoa(bin)}`;
      };
      rd.readAsArrayBuffer(f);
    },

    applyDraftFilamentPreset(presetId) {
      const p = FILAMENT_PRESETS.find((x) => x.id === presetId);
      if (!p || !this.draft) return;
      this.draft.preset = p.id;
      this.draft.material = p.material;
      this.draft.detailed_material = p.detailed;
      this.draft.modifier = p.modifier;
      this.draft.min_temp_c = p.min_temp_c;
      this.draft.max_temp_c = p.max_temp_c;
      this.draft.target_temp_c = p.target_temp_c;
      this.draft.bed_temp_c = p.bed_temp_c;
      this.draft.drying_temp_c = p.drying_temp_c;
      this.draft.drying_time_h = p.drying_time_h;
      this.draft.diameter_mm = p.diameter_mm;
      this.draft.nozzle_diameter_mm = p.nozzle_diameter_mm;
      this.draft.spool_weight_g = p.spool_weight_g;
      this.draft.filament_length_m = p.filament_length_m;
      this.draft.density_g_cm3 = p.density_g_cm3;
    },

    openFilamentCloneLab(format = null) {
      if (format) this.filamentForm.format = format;
      this.modalOpen = false;
      this.cloneCardsOpen['clone_filament'] = true;
      this.tab = 'clone';
      setTimeout(() => {
        const el = document.getElementById('clone-filament-card');
        if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 60);
    },

    saveDraft() {
      let recToSave = { ...this.draft };
      if (recToSave.kind === 'filament') {
        if (recToSave.format !== 'openspool' && recToSave.format !== 'opentag3d') {
          this.notify('Non-NDEF filament formats must be written from Clone & Tools (#4 3D Printer Filament Spool Writer).', 'info');
          return;
        }
        const encoded = recToSave.format === 'openspool'
          ? encodeOpenSpoolNdefRecord(recToSave)
          : encodeOpenTag3DNdefRecord(recToSave);
        recToSave = { ...encoded, id: recToSave.id || '' };
      }
      if (this.editIdx === -1) this.writeRecords.push({ ...recToSave, _uid: this._recSeq++ });
      else this.writeRecords[this.editIdx] = { ...recToSave, _uid: this.writeRecords[this.editIdx]._uid };
      this.modalOpen = false;
      this.updateNdefSize();
    },

    duplicateRecord(idx) {
      this.writeRecords.splice(idx + 1, 0, { ...this.writeRecords[idx], _uid: this._recSeq++ });
      this.updateNdefSize();
    },

    removeRecord(idx) {
      this.writeRecords.splice(idx, 1);
      this.updateNdefSize();
    },

    moveRecord(idx, delta) {
      const ni = idx + delta;
      if (ni < 0 || ni >= this.writeRecords.length) return;
      const [item] = this.writeRecords.splice(idx, 1);
      this.writeRecords.splice(ni, 0, item);
    },

    dropRecord(targetIdx) {
      if (this.dragIdx === -1 || this.dragIdx === targetIdx) { this.dragOverIdx = -1; return; }
      const [item] = this.writeRecords.splice(this.dragIdx, 1);
      this.writeRecords.splice(targetIdx, 0, item);
      this.dragIdx = -1;
      this.dragOverIdx = -1;
    },

    clearWriteRecords() {
      this.writeRecords = [];
      this.writeLockTlvHex = '';
      this.writeLockTlvSourceChip = '';
      this.updateNdefSize();
    },

    _syncLockTlvStateFromSource(hasLockTlv, lockHex = '', sourceChip = '', savedMode = '') {
      this.writePrependLockTlv = Boolean(hasLockTlv);
      if (!hasLockTlv) {
        this.writeLockTlvMode = 'auto';
        this.writeLockTlvHex = '';
        this.writeLockTlvSourceChip = '';
        return;
      }
      if (savedMode && (savedMode === 'auto' || savedMode === 'custom' || LOCK_CONTROL_TLV_PRESETS.some((p) => p.valueHex === savedMode))) {
        this.writeLockTlvMode = savedMode;
        if (savedMode === 'custom' && lockHex) {
          try {
            const b = parseCustomLockControlTlv(lockHex);
            if (b) this.writeLockTlvCustomHex = fmtHex(b.slice(2));
          } catch {}
        }
        this.writeLockTlvHex = savedMode === 'auto' ? lockHex : '';
        this.writeLockTlvSourceChip = savedMode === 'auto' ? sourceChip : '';
        return;
      }
      if (!lockHex) {
        this.writeLockTlvMode = 'auto';
        this.writeLockTlvHex = '';
        this.writeLockTlvSourceChip = '';
        return;
      }
      try {
        const parsed = parseCustomLockControlTlv(lockHex);
        const fullNorm = fmtHex(parsed);
        const val3 = fmtHex(parsed.slice(2));
        if (sourceChip) {
          const native = getFactoryLockControlTlv(sourceChip, '');
          if (native && fmtHex(native) === fullNorm) {
            this.writeLockTlvMode = 'auto';
            this.writeLockTlvHex = fullNorm;
            this.writeLockTlvSourceChip = sourceChip;
            return;
          }
        }
        const matchedPreset = LOCK_CONTROL_TLV_PRESETS.find((p) => p.valueHex === val3);
        if (matchedPreset) {
          this.writeLockTlvMode = matchedPreset.valueHex;
          this.writeLockTlvHex = fullNorm;
          this.writeLockTlvSourceChip = '';
        } else {
          this.writeLockTlvMode = 'custom';
          this.writeLockTlvCustomHex = val3;
          this.writeLockTlvHex = fullNorm;
          this.writeLockTlvSourceChip = '';
        }
      } catch {
        this.writeLockTlvMode = 'auto';
        this.writeLockTlvHex = '';
        this.writeLockTlvSourceChip = '';
      }
    },

    onLockTlvModeChange() {
      if (this.writeLockTlvMode !== 'auto') {
        this.writeLockTlvSourceChip = '';
      }
      this.updateNdefSize();
    },

    resolveWriteLockTlvOptions() {
      if (!this.writePrependLockTlv) {
        return { prependLockTlv: false, lockTlvHex: '', lockTlvSourceChip: '' };
      }
      if (this.writeLockTlvMode === 'auto') {
        return {
          prependLockTlv: true,
          lockTlvHex: this.writeLockTlvHex || '',
          lockTlvSourceChip: this.writeLockTlvSourceChip || '',
        };
      }
      if (this.writeLockTlvMode === 'custom') {
        const parsed = parseCustomLockControlTlv(this.writeLockTlvCustomHex);
        if (!parsed) throw new Error('Enter 3 hex value bytes for Custom Lock Control TLV (e.g. A0 0C 34)');
        return { prependLockTlv: true, lockTlvHex: fmtHex(parsed), lockTlvSourceChip: '' };
      }
      return { prependLockTlv: true, lockTlvHex: `01 03 ${this.writeLockTlvMode}`, lockTlvSourceChip: '' };
    },

    lockTlvPreviewSummary() {
      if (!this.writePrependLockTlv || this.writeLockTlvMode === 'auto') return '';
      try {
        const opts = this.resolveWriteLockTlvOptions();
        const bytes = parseCustomLockControlTlv(opts.lockTlvHex);
        const dec = decodeControlTlvValue(0x01, bytes.slice(2));
        if (!dec) return opts.lockTlvHex;
        return `P${dec.page}+${dec.pageByteOffset} · ${dec.count}b · ${dec.bytesPerLockBit}B/bit`;
      } catch {
        return 'Invalid hex';
      }
    },

    lockTlvPreviewTooltip() {
      if (!this.writePrependLockTlv) return '';
      if (this.writeLockTlvMode === 'auto') {
        return 'Auto mode selects the official NFC Forum / NXP 5-byte Lock Control TLV matching the detected target chip silicon.';
      }
      try {
        const opts = this.resolveWriteLockTlvOptions();
        const bytes = parseCustomLockControlTlv(opts.lockTlvHex);
        const dec = decodeControlTlvValue(0x01, bytes.slice(2));
        if (!dec) return `Explicit Lock Control TLV: ${opts.lockTlvHex}`;
        return `Explicit Lock Control TLV (${opts.lockTlvHex}): dynamic lock bits at byte ${dec.byteAddr} (Page ${dec.page} + ${dec.pageByteOffset}), ${dec.count} lock bits, ${dec.bytesPerLockBit} bytes per lock bit (${dec.spanBytes}B lock span), PageControl PagesAddr step = ${dec.bytesPerPage}B.`;
      } catch (e) {
        return e.message;
      }
    },

    updateNdefSize() {
      try {
        const ndef = encodeRecords(this.writeRecords);
        let lockPrefix = null;
        if (this.writePrependLockTlv) {
          if (this.writeLockTlvMode === 'auto') {
            lockPrefix = getFactoryLockControlTlv(Number(this.targetCapacity) || 504, '');
          } else {
            try {
              const opts = this.resolveWriteLockTlvOptions();
              lockPrefix = getFactoryLockControlTlv(Number(this.targetCapacity) || 504, opts.lockTlvHex);
            } catch {
              lockPrefix = new Uint8Array(5);
            }
          }
        }
        const isType4Cap = Number(this.targetCapacity) === 256;
        const tlv = wrapNdefTlv(ndef, { prependLockTlv: !isType4Cap && Boolean(lockPrefix), lockTlvBytes: isType4Cap ? null : lockPrefix });
        this.ndefSize = {
          ndef_bytes: ndef.length,
          tlv_bytes: isType4Cap
            ? (ndef.length ? (ndef.length + 2) : 0)
            : (ndef.length ? tlv.length : (lockPrefix ? lockPrefix.length : 0)),
          lock_tlv_bytes: isType4Cap ? 0 : (lockPrefix ? lockPrefix.length : 0),
        };
      } catch {
        this.ndefSize = { ndef_bytes: 0, tlv_bytes: 0, lock_tlv_bytes: 0 };
      }
    },

    async writeToTag() {
      if (this.writeHiddenMode === 'stego' && !this.writeHiddenText) {
        this.notify('Enter hidden payload text for Post-0xFE Stego Vault', 'err'); return;
      }
      let lockOpts;
      try {
        lockOpts = this.resolveWriteLockTlvOptions();
      } catch (e) {
        this.notify(e.message, 'err'); return;
      }
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.writeNdef(this.writeRecords, {
          passwordHex: this.writePassword,
          ulcKeyHex: (this.ulcForm.activeForReadWrite && this.ulcForm.mode !== 'ulaes') ? this.ulcForm.keyHex : '',
          ntag224KeyHex: this.activeNtag224KeyHex({ forWrite: true }),
          ntag424KeyHex: this.ntag424Form.authKeyHex,
          customKeys: this.customKeys,
          verify: this.writeVerify,
          prependLockTlv: lockOpts.prependLockTlv,
          lockTlvHex: lockOpts.lockTlvHex,
          lockTlvSourceChip: lockOpts.lockTlvSourceChip,
          hiddenMode: this.writeHiddenMode,
          hiddenText: this.writeHiddenText,
          hiddenPassphrase: this.writeHiddenPassphrase,
          hiddenAsHex: this.writeHiddenAsHex,
        });
        const lNote = res.lock_tlv_bytes ? ` + ${res.lock_tlv_bytes}B Lock TLV 0x01` : '';
        const hNote = res.hidden_bytes ? ` + ${res.hidden_bytes}B hidden after 0xFE` : '';
        this.notify(`Wrote ${res.ndef_bytes}B${lNote}${hNote} to ${res.chip} (verified=${res.verified})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    decryptReadStegoVault() {
      if (!this.lastTag || !this.lastTag.hidden_data) return;
      try {
        const raw = parseHex(this.lastTag.hidden_data.rawAfterFeHex || this.lastTag.hidden_data.trailingHex);
        const dec = unpackStegoVault(raw, this.readStegoPass);
        this.readStegoDecrypted = dec.plaintext;
        this.notify(dec.encrypted ? 'Decrypted hidden post-0xFE AES-128 vault!' : 'Decoded unencrypted post-0xFE vault!');
      } catch (e) {
        this.readStegoDecrypted = '';
        this.notify(e.message, 'err');
      }
    },

    async toggleBatchWrite() {
      if (this.batchWriteRunning) { this.batchWriteRunning = false; return; }
      if (!this.connected) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.batchWriteRunning = true;
      this.batchWriteCount = 0;
      let lockOpts;
      try {
        lockOpts = this.resolveWriteLockTlvOptions();
      } catch (e) {
        this.batchWriteRunning = false;
        this.notify(e.message, 'err');
        return;
      }
      let lastUid = '';
      this.notify('Batch Write active - tap tags one after another', 'info');
      try {
        while (this.batchWriteRunning && this.connected) {
          try {
            const found = await driver.inListPassiveTarget(1, 0x00, new Uint8Array(0), 400);
            if (!found.length) { lastUid = ''; await sleep(250); continue; }
            const uid = fmtHex(found[0].uid);
            if (uid === lastUid) { await sleep(300); continue; }
            await tags.writeNdef(this.writeRecords, {
              passwordHex: this.writePassword,
              ulcKeyHex: (this.ulcForm.activeForReadWrite && this.ulcForm.mode !== 'ulaes') ? this.ulcForm.keyHex : '',
              ntag224KeyHex: this.activeNtag224KeyHex({ forWrite: true }),
              ntag424KeyHex: this.ntag424Form.authKeyHex,
              customKeys: this.customKeys,
              verify: this.writeVerify,
              prependLockTlv: lockOpts.prependLockTlv,
              lockTlvHex: lockOpts.lockTlvHex,
              lockTlvSourceChip: lockOpts.lockTlvSourceChip,
              hiddenMode: this.writeHiddenMode,
              hiddenText: this.writeHiddenText,
              hiddenPassphrase: this.writeHiddenPassphrase,
              hiddenAsHex: this.writeHiddenAsHex,
            });
            lastUid = uid;
            this.batchWriteCount++;
            this.notify(`Batch #${this.batchWriteCount} written (${uid})`);
          } catch (e) {
            this.notify(`Batch write error: ${e.message}`, 'err');
            await sleep(800);
          }
        }
      } finally {
        this.batchWriteRunning = false;
      }
    },

    // Profiles (localStorage)
    loadProfiles() {
      try { this.profiles = JSON.parse(localStorage.getItem(PROFILES_KEY) || '[]'); } catch { this.profiles = []; }
    },
    saveProfile() {
      let lockOpts = { prependLockTlv: false, lockTlvHex: '' };
      try {
        lockOpts = this.resolveWriteLockTlvOptions();
      } catch (e) {
        this.notify(e.message, 'err');
        return;
      }
      const name = this.profileName.trim() || `Profile ${this.profiles.length + 1}`;
      this.profiles.unshift({
        name,
        records: JSON.parse(JSON.stringify(this.writeRecords)),
        prependLockTlv: Boolean(lockOpts.prependLockTlv),
        lockTlvMode: lockOpts.prependLockTlv ? this.writeLockTlvMode : 'auto',
        lockTlvHex: lockOpts.prependLockTlv ? (lockOpts.lockTlvHex || '') : '',
        savedAt: new Date().toLocaleString(),
      });
      localStorage.setItem(PROFILES_KEY, JSON.stringify(this.profiles));
      this.profileName = '';
      this.notify(`Saved profile "${name}"`);
    },
    applyProfile(p) {
      this.writeRecords = p.records.map((r) => ({ ...r, _uid: this._recSeq++ }));
      this._syncLockTlvStateFromSource(Boolean(p.prependLockTlv), p.lockTlvHex || '', '', p.lockTlvMode || '');
      this.updateNdefSize();
      this.notify(`Loaded profile "${p.name}"`, 'info');
    },
    deleteProfile(idx) {
      this.profiles.splice(idx, 1);
      localStorage.setItem(PROFILES_KEY, JSON.stringify(this.profiles));
    },

    // Clone & Tools
    async cloneTag() {
      if (!this.lastTag) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.cloneTag(this.lastTag, {
          mode: this.cloneMode,
          passwordHex: this.clonePassword,
          ulcKeyHex: (this.ulcForm.activeForReadWrite && this.ulcForm.mode !== 'ulaes') ? this.ulcForm.keyHex : '',
          ntag224KeyHex: this.activeNtag224KeyHex({ forWrite: true }),
          ntag424KeyHex: this.ntag424Form.authKeyHex,
        });
        this.notify(`Cloned to ${res.chip} (UID ${res.uid})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async toggleBatchClone() {
      if (this.batchCloneRunning) { this.batchCloneRunning = false; return; }
      if (!this.lastTag || !this.connected) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.batchCloneRunning = true;
      this.batchCloneCount = 0;
      let lastUid = '';
      this.notify('Batch Clone active - tap target tags one after another', 'info');
      try {
        while (this.batchCloneRunning && this.connected) {
          try {
            const found = await driver.inListPassiveTarget(1, 0x00, new Uint8Array(0), 400);
            if (!found.length) { lastUid = ''; await sleep(250); continue; }
            const uid = fmtHex(found[0].uid);
            if (uid === lastUid) { await sleep(300); continue; }
            await tags.cloneTag(this.lastTag, {
              mode: this.cloneMode,
              passwordHex: this.clonePassword,
              ulcKeyHex: (this.ulcForm.activeForReadWrite && this.ulcForm.mode !== 'ulaes') ? this.ulcForm.keyHex : '',
              ntag224KeyHex: this.activeNtag224KeyHex({ forWrite: true }),
              ntag424KeyHex: this.ntag424Form.authKeyHex,
            });
            lastUid = uid;
            this.batchCloneCount++;
            this.notify(`Cloned #${this.batchCloneCount} (${uid})`);
          } catch (e) {
            this.notify(`Batch clone error: ${e.message}`, 'err');
            await sleep(800);
          }
        }
      } finally {
        this.batchCloneRunning = false;
      }
    },

    async eraseTag() {
      if (!window.confirm('WARNING: Erase Tag will overwrite all user memory pages on the tag with zeros. Continue?')) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.eraseTag({
          passwordHex: this.erasePassword,
          ulcKeyHex: (this.ulcForm.activeForReadWrite && this.ulcForm.mode !== 'ulaes') ? this.ulcForm.keyHex : '',
          ntag224KeyHex: this.activeNtag224KeyHex({ forWrite: true }),
          formatNdef: this.eraseFormat,
        });
        this.notify(`Erased ${res.chip}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async setPassword() {
      const limNote = this.pwdForm.authLimit > 0
        ? `\nAUTHLIM=${this.pwdForm.authLimit}: Exceeding ${this.pwdForm.authLimit} wrong password attempts will PERMANENTLY LOCK OUT this tag!`
        : '';
      const msg = `WARNING: Setting NTAG21x password protection.\n\nPWD: ${this.pwdForm.password}\nPACK: ${this.pwdForm.pack}\nAUTH0 start page: ${this.pwdForm.auth0}\nProtect Reads: ${this.pwdForm.protectRead ? 'YES' : 'NO'}${limNote}\n\nIf you forget this password, protected pages cannot be recovered. Continue?`;
      if (!window.confirm(msg)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.setPassword(this.pwdForm.password, this.pwdForm.pack, {
          auth0: this.pwdForm.auth0,
          protectRead: this.pwdForm.protectRead,
          authLimit: this.pwdForm.authLimit,
          currentPwdHex: this.pwdForm.currentPassword,
        });
        this.notify(`Password set on ${res.chip} (AUTH0=${res.auth0})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async removePassword() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.removePassword(this.pwdForm.currentPassword || this.pwdForm.password);
        this.notify(`Password removed from ${res.chip}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    async applyMirrorAndCounter() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.configureNtagMirrorAndCounter(this.mirrorForm);
        this.notify(`Updated ${res.chip} mirror/counter config`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    // MIFARE Classic Custom Keys & Value Blocks
    loadCustomKeys() {
      try { this.customKeys = JSON.parse(localStorage.getItem(CUSTOM_KEYS_STORAGE) || '[]'); } catch { this.customKeys = []; }
    },
    addCustomKey() {
      const cleaned = this.newCustomKey.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
      if (cleaned.length !== 12) { this.notify('MIFARE key must be exactly 6 bytes (12 hex chars)', 'err'); return; }
      if (!this.customKeys.includes(cleaned)) {
        this.customKeys.unshift(cleaned);
        localStorage.setItem(CUSTOM_KEYS_STORAGE, JSON.stringify(this.customKeys));
      }
      this.newCustomKey = '';
      this.notify(`Added custom key ${cleaned}`);
    },
    removeCustomKey(idx) {
      this.customKeys.splice(idx, 1);
      localStorage.setItem(CUSTOM_KEYS_STORAGE, JSON.stringify(this.customKeys));
    },
    importKeyDictFile(ev) {
      const f = ev.target.files[0];
      if (!f) return;
      const rd = new FileReader();
      rd.onload = () => {
        const multi = parseMultiKeyDictionary(new Uint8Array(rd.result));
        const parsed = multi.keys6;
        if (!parsed.length) {
          if (multi.total > 0) {
            if (multi.keys16.length) this.dfForm.keyHex = multi.keys16[0];
            if (multi.passwords4.length) this.readPassword = multi.passwords4[0];
            this.notify(`Parsed ${multi.total} non-Classic key(s) from ${f.name} (16B: ${multi.keys16.length}, 8B: ${multi.keys8.length}, 4B: ${multi.passwords4.length})`, 'info');
            return;
          }
          this.notify(`No valid hex keys found in ${f.name}`, 'err');
          return;
        }
        if (parsed.length > 32) {
          this.keyScanCustomKeys = parsed;
          this.keyScanCustomName = f.name;
          this.keyScanPreset = 'custom';
          this.notify(`Loaded ${parsed.length} keys from ${f.name} into Lab #1 Key Dictionary Scanner (keeps normal Tap & Read fast)`, 'info');
          return;
        }
        let added = 0;
        for (const k of parsed) {
          if (!this.customKeys.includes(k)) { this.customKeys.push(k); added++; }
        }
        localStorage.setItem(CUSTOM_KEYS_STORAGE, JSON.stringify(this.customKeys));
        this.notify(`Imported ${added} new key(s) from ${f.name} (${this.customKeys.length} pinned for Read)`);
      };
      rd.readAsArrayBuffer(f);
      ev.target.value = '';
    },

    // --- Offline MIFARE Classic Key Dictionary Scanner (Read quick-scan + Lab #1) ---
    activeKeyScanList(presetOverride = null) {
      const p = presetOverride || this.keyScanPreset;
      if (p === 'custom') return this.keyScanCustomKeys;
      return getBuiltInMifareKeyList(p);
    },
    keyScanEstimateText() {
      const keys = this.activeKeyScanList();
      const mult = (this.keyScanTryA ? 1 : 0) + (this.keyScanTryB ? 1 : 0);
      const secPerLocked = ((keys.length * mult) * 0.055);
      const secStr = secPerLocked < 60 ? `~${Math.max(1, Math.round(secPerLocked))}s` : `~${(secPerLocked / 60).toFixed(1)} min`;
      return `${keys.length} key(s) · ${secStr} per locked sector on PN532`;
    },
    uploadKeyScanDict(ev) {
      const f = ev.target.files[0];
      if (!f) return;
      const rd = new FileReader();
      rd.onload = () => {
        const multi = parseMultiKeyDictionary(new Uint8Array(rd.result));
        const parsed = multi.keys6;
        if (!parsed.length) {
          if (multi.total > 0) {
            this.notify(`${f.name} contains ${multi.total} non-6B key(s) (16B: ${multi.keys16.length}, 8B: ${multi.keys8.length}, 4B: ${multi.passwords4.length}); Lab #1 scans 6-byte MIFARE Classic keys`, 'info');
            return;
          }
          this.notify(`No valid 12-hex keys found in ${f.name}`, 'err');
          return;
        }
        this.keyScanCustomKeys = parsed;
        this.keyScanCustomName = f.name;
        this.keyScanPreset = 'custom';
        this.notify(`Loaded ${parsed.length} offline key(s) from ${f.name}`, 'info');
      };
      rd.readAsArrayBuffer(f);
      ev.target.value = '';
    },
    applyPastedKeyScanDict() {
      const parsed = parseKeyDictionary(this.keyScanCustomPaste);
      if (!parsed.length) { this.notify('Paste one or more 12-hex-character MIFARE keys (one per line)', 'err'); return; }
      this.keyScanCustomKeys = parsed;
      this.keyScanCustomName = 'Pasted list';
      this.keyScanPreset = 'custom';
      this.notify(`Loaded ${parsed.length} pasted key(s) into scanner`, 'info');
    },
    openKeyDictLab(scope = 'locked') {
      this.keyScanScope = scope;
      this.tab = 'labs';
      this.labsOpen['lab19'] = true;
    },
    stopKeyScan() {
      this.keyScanAbort = true;
    },
    async runQuickPublicKeysOnLocked() {
      return this.runKeyDictScan({ presetOverride: 'all_public', scopeOverride: 'locked' });
    },
    async runKeyDictScan({ presetOverride = null, scopeOverride = null } = {}) {
      if (!this.connected || this.keyScanRunning) return;
      const keys = this.activeKeyScanList(presetOverride);
      if (!keys.length) {
        this.notify('Select a built-in key list or upload a .dic/.keys/.nfc file first', 'err');
        return;
      }
      await this._stopEmuIfRunning();
      this.autoRead = false;
      this.keyScanRunning = true;
      this.keyScanAbort = false;
      this.keyScanResult = null;
      this.keyScanProgress = { pct: 0, sector: 0, totalSectors: 0, keyIndex: 0, totalKeys: keys.length, keyHex: '', keyType: 'A', elapsedMs: 0, etaMs: 0, found: [], foundCount: 0 };

      const scope = scopeOverride || this.keyScanScope;
      let targetSectors = null;
      if (scope === 'single') {
        targetSectors = [Math.max(0, Math.min(39, Number(this.keyScanSingleSector) || 0))];
      } else if (scope === 'locked' && this.lastTag && this.lastTag.sectors && this.lastTag.sectors.length) {
        const locked = this.lastTag.sectors.filter((s) => !s.authed).map((s) => s.sector);
        if (locked.length) targetSectors = locked;
      }

      try {
        const res = await tags.scanMifareKeys({
          keys,
          sectors: targetSectors,
          tryKeyA: this.keyScanTryA,
          tryKeyB: this.keyScanTryB,
          stopAtFirstKeyPerSector: this.keyScanStopFirst,
          shouldStop: () => this.keyScanAbort,
          onProgress: (p) => { this.keyScanProgress = p; },
        });
        this.keyScanResult = res;
        if (res.found.length) {
          this.notify(`Found ${res.uniqueKeys.length} key(s) unlocking ${res.found.length} sector(s) on ${res.chip}!`);
        } else if (res.aborted) {
          this.notify('Key scan stopped by user', 'info');
        } else {
          this.notify(`No matching keys found across ${res.sectorsScanned.length} sector(s) (${res.keysTested} keys tested)`, 'info');
        }
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.keyScanRunning = false;
        this.keyScanAbort = false;
      }
    },
    async applyFoundKeysAndRead(keysToUse = null) {
      const list = Array.isArray(keysToUse)
        ? keysToUse
        : (this.keyScanResult ? this.keyScanResult.uniqueKeys : []);
      let added = 0;
      for (const raw of list) {
        const k = String(raw || '').replace(/[^0-9A-F]/gi, '').toUpperCase();
        if (k.length === 12 && !this.customKeys.includes(k)) {
          this.customKeys.unshift(k);
          added++;
        }
      }
      if (added > 0) {
        localStorage.setItem(CUSTOM_KEYS_STORAGE, JSON.stringify(this.customKeys));
      }
      this.tab = 'read';
      this.notify(
        added > 0
          ? `Added ${added} discovered key(s) to Read - reading card now…`
          : 'Reading card with discovered key(s)…',
        'info',
      );
      if (this.connected && !this.busy) {
        await this.readTag();
      }
    },
    downloadKeyScanDic(keys = null, filename = 'field532-keys.dic', title = 'Field532 Offline Key List') {
      const list = Array.isArray(keys) ? keys : this.activeKeyScanList();
      if (!list.length) { this.notify('No keys to export', 'err'); return; }
      this.downloadBlob(formatKeyListAsDic(list, title), filename, 'text/plain');
    },
    computedTrailerHex() {
      try {
        const toBits = (s) => [Number(s[0]), Number(s[1]), Number(s[2])];
        const b = buildSectorTrailer({
          keyAHex: this.trailerCalc.keyA,
          keyBHex: this.trailerCalc.keyB,
          b0: toBits(this.trailerCalc.b0),
          b1: toBits(this.trailerCalc.b1),
          b2: toBits(this.trailerCalc.b2),
          trailer: toBits(this.trailerCalc.tr),
          gpb: parseInt(this.trailerCalc.gpb || '69', 16),
        });
        return fmtHex(b);
      } catch (e) { return `Invalid: ${e.message}`; }
    },
    copyTrailerToBlockWriter() {
      const h = this.computedTrailerHex();
      if (h.startsWith('Invalid')) { this.notify(h, 'err'); return; }
      this.mfcBlockForm.hex = h.replace(/\s+/g, '');
      this.cloneCardsOpen.clone_magic = true;
      this.notify('Copied 16-byte Sector Trailer to Raw Block Writer (#10)', 'info');
    },
    async formatMifareMadNdef() {
      const k = (this.vbForm.keyHex || 'FFFFFFFFFFFF').trim().toUpperCase();
      if (!window.confirm(`WARNING: Format MIFARE Classic 1K as NFC Forum MAD1 NDEF?\n\nThis overwrites Sector 0 Blocks 1-3 (MAD1, Key A = A0A1A2A3A4A5) and Sector 1..15 trailers (Key A = D3F7D3F7D3F7) and sets admin Key B = ${k} (from the Auth Key field). Continue?`)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await tags.formatMifareClassicNdef({ currentKeyHex: this.vbForm.keyHex, keyBHex: this.vbForm.keyHex });
        this.notify(`Formatted MIFARE Classic MAD1 NDEF (${r.sectorsFormatted} sectors, CRC=0x${r.crc.toString(16).toUpperCase()})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async cloneFullMagic1k() {
      if (!this.lastTag || !this.lastTag.sectors || !this.lastTag.sectors.length) {
        this.notify('Load or read a MIFARE Classic dump first', 'err'); return;
      }
      const totalBlks = this.lastTag.sectors.length > 32 ? 256 : (this.lastTag.sectors.length === 32 ? 128 : (this.lastTag.sectors.length === 5 ? 20 : 64));
      if (!window.confirm(`DANGER: Full Magic Card Clone (${this.magicForm.mode.toUpperCase()})!\n\nThis writes Block 0 (UID ${this.lastTag.uid}) AND up to ${totalBlks} blocks including sector trailers onto the target magic card. Continue?`)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await tags.cloneMifareClassicFull(this.lastTag, {
          mode: this.magicForm.mode,
          keyHex: this.magicForm.keyHex,
          gen4PasswordHex: this.magicForm.gen4PasswordHex,
        });
        this.notify(`Cloned ${r.blocksWritten} blocks onto ${r.mode.toUpperCase()} Magic Card!`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async scanMulti() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const found = await tags.scanMultiTargets();
        activeBundleBytes = null;
        this.importedBundle = null;
        this.bundleSearch = '';
        const keepCurrent = Boolean(
          this.lastTag &&
          this.lastTag.uid_compact &&
          found.some((m) => m.uid_compact === this.lastTag.uid_compact)
        );
        if (!keepCurrent && this.lastTag) {
          this._activateReadTag(null, { multiTargets: found });
        } else {
          this.multiTargets = found;
        }
        this.notify(`Multi-Tag Poll found ${this.multiTargets.length} ISO 14443-A target(s)`, 'info');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async readMultiTarget(mt) {
      if (!this.connected || this.busy || !mt) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const prevMulti = this.multiTargets.length > 1 ? [...this.multiTargets] : [];
        const tag = await tags.readTag({
          passwordHex: this.readPassword,
          ulcKeyHex: (this.ulcForm.activeForReadWrite && this.ulcForm.mode !== 'ulaes') ? this.ulcForm.keyHex : '',
          ntag224KeyHex: this.activeNtag224KeyHex(),
          customKeys: this.customKeys,
          timeoutMs: 4000,
          resetRf: true,
          targetUidCompact: mt.uid_compact,
          onDetected: (det) => {
            this.detectingTag = det;
          },
          onProgress: (prog) => {
            if (this.detectingTag) this.detectingTag = { ...this.detectingTag, progress: prog };
          },
        });
        const nextMulti = (tag.co_detected_targets && tag.co_detected_targets.length > 1)
          ? tag.co_detected_targets
          : prevMulti;
        this._activateReadTag(tag, { multiTargets: nextMulti });
        const propNote = tag.filament_tag ? ` · ${tag.filament_tag.format_label}` : (tag.proprietary_tag ? ` · ${tag.proprietary_tag.platform}` : '');
        const decNote = tag.decrypted_data && tag.decrypted_data.verified === true ? ' · Decrypted' : '';
        this.notify(`Viewing ${tag.chip} (UID ${tag.uid}${propNote}${decNote})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally {
        this.detectingTag = null;
        if (this._autoReadActive && this.connected) {
          await driver.setMaxRetries(0x20, 0x01, 0x03).catch(() => {});
        }
        this.busy = false;
      }
    },
    async readEmvDetails(aidHex) {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.emvPublicResult = await tags.readEmvAppDetails(aidHex);
        if (this.lastTag) {
          const prevEmv = (this.lastTag.emv && typeof this.lastTag.emv === 'object') ? this.lastTag.emv : { apps: [] };
          const aidKey = this.emvPublicResult.aid || String(aidHex || '').replace(/\s+/g, '').toUpperCase();
          this.lastTag.emv = {
            ...prevEmv,
            public_details: { ...(prevEmv.public_details || {}), [aidKey]: this.emvPublicResult },
            last_public_result: this.emvPublicResult,
          };
        }
        this.notify(`Read EMV public data for AID ${aidHex}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async scanFeliCaSystems() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await tags.requestFeliCaSystemCodes();
        this.felicaServiceResult = { ...r, blocks: [] };
        if (this.lastTag) {
          const prevFel = (this.lastTag.felica && typeof this.lastTag.felica === 'object') ? this.lastTag.felica : {};
          this.lastTag.felica = {
            ...prevFel,
            idm: r.idm || prevFel.idm || '',
            system_codes: r.systemCodes || [],
            last_service_result: this.felicaServiceResult,
          };
        }
        this.notify(`FeliCa System Codes: ${r.systemCodes.join(', ') || 'none'}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async readFeliCaSvc() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.felicaServiceResult = await tags.readFeliCaService(this.felicaServiceHex, 0, 4);
        if (this.lastTag) {
          const prevFel = (this.lastTag.felica && typeof this.lastTag.felica === 'object') ? this.lastTag.felica : {};
          const svcKey = (this.felicaServiceResult.service || this.felicaServiceHex || '').toUpperCase();
          this.lastTag.felica = {
            ...prevFel,
            idm: this.felicaServiceResult.idm || prevFel.idm || '',
            services: { ...(prevFel.services || {}), [svcKey]: this.felicaServiceResult.blocks || [] },
            last_service_result: this.felicaServiceResult,
          };
          this._structuredCacheKey = '';
          if (!this.inspected) this._initDefaultInspector(this.lastTag);
        }
        this.notify(`Read ${this.felicaServiceResult.blocks.length} block(s) from FeliCa service ${this.felicaServiceHex}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async readEv1Counters() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.ev1Counters = await tags.readUltralightEv1Counters();
        if (this.lastTag) this.lastTag.ev1_counters = this.ev1Counters;
        this.notify('Read Ultralight EV1 counters & tearing flags');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async incrEv1Counter() {
      if (!window.confirm(`WARNING: Ultralight EV1 Counter #${this.ev1IncrIdx} is ONE-WAY (cannot be decremented). Increment by +${this.ev1IncrDelta}?`)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await tags.incrementUltralightEv1Counter(this.ev1IncrIdx, this.ev1IncrDelta);
        this.notify(`Counter #${r.index} incremented -> ${r.value}`);
        await this.readEv1Counters();
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async selectI2cSector() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        await tags.ntagI2cSelectSector(this.i2cSector);
        this.notify(`Selected NTAG I2C Plus Sector ${this.i2cSector}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async runDesfireOp(op) {
      if (op === 'write' && this.multiTargets && this.multiTargets.length > 1) { this.notify('Multiple tags detected on coil — leave only 1 card on the reader before writing.', 'err'); return; }
      if (op === 'write' && !window.confirm(`WARNING: Write ${this.dfForm.dataHex} to DESFire AID ${this.dfForm.aidHex} File #${this.dfForm.fileId} at offset ${this.dfForm.offset}?`)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await tags.desfireRunAuthAndFile({ ...this.dfForm, op });
        this.dfResult = JSON.stringify(r);
        this.notify(`DESFire ${op} succeeded`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    openDesfireLab() {
      const firstApp = this.lastTag?.desfire?.applications?.[0];
      if (firstApp?.aid && /^[0-9A-Fa-f]{6}$/.test(firstApp.aid)) {
        this.dfForm.aidHex = firstApp.aid.toUpperCase();
        if (firstApp.files?.[0] && Number.isFinite(Number(firstApp.files[0].id))) {
          this.dfForm.fileId = Number(firstApp.files[0].id);
        }
        if (firstApp.keys?.[0]?.keyHex && /^[0-9A-Fa-f]{16,32}$/.test(firstApp.keys[0].keyHex)) {
          this.dfForm.keyNo = Number(firstApp.keys[0].keyNo) || 0;
          this.dfForm.keyHex = firstApp.keys[0].keyHex.toUpperCase();
        }
      }
      this.tab = 'clone';
      this.cloneCardsOpen.clone_desfire = true;
      this.notify('Opened MIFARE DESFire Auth / File Workbench in Clone & Tools #12', 'info');
    },
    openBacLab() {
      this.tab = 'clone';
      this.cloneCardsOpen.clone_bac = true;
      this.notify('Opened ICAO 9303 ePassport MRZ BAC Workbench in Clone & Tools #14', 'info');
    },
    openUlAesLab() {
      this.ulcForm.mode = 'ulaes';
      if (this.lastTag?.ultralight_aes) {
        this.ulcForm.auth0 = this.lastTag.ultralight_aes.auth0 ?? 60;
        this.ulcForm.auth1 = this.lastTag.ultralight_aes.protReadWrite ? 0 : 1;
        this.ulcForm.cmacProt = Boolean(this.lastTag.ultralight_aes.cmacProt);
      }
      this.tab = 'clone';
      this.cloneCardsOpen.clone_ulc = true;
      this.notify('Opened MIFARE Ultralight AES Workbench in Clone & Tools #8', 'info');
    },
    openCipurseLab() {
      if (this.lastTag?.security_card?.cipurse?.aid) {
        this.cipurseForm.aidHex = this.lastTag.security_card.cipurse.aid;
      }
      this.tab = 'clone';
      this.cloneCardsOpen.clone_desfire = true;
      this.notify('Opened OSPT CIPURSE Workbench in Clone & Tools #12', 'info');
    },
    async runCipurseAction(op) {
      if (op === 'write' && this.multiTargets && this.multiTargets.length > 1) {
        this.notify('Multiple tags detected on coil — leave only 1 card on the reader before writing.', 'err');
        return;
      }
      if (op === 'write' && !window.confirm(`WARNING: Write ${this.cipurseForm.dataHex} to CIPURSE EF ${this.cipurseForm.fileIdHex} at offset ${this.cipurseForm.offset}?`)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await tags.runCipurseOp({ ...this.cipurseForm, op });
        this.cipurseResult = JSON.stringify(r);
        this.notify(`OSPT CIPURSE ${op} succeeded`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    verifySunLocally() {
      try {
        this.sunResult = verifyNtag424Sun({
          ...this.sunForm,
          sdmEncKeyHex: this.ntag424Form.sdmEncKeyHex || this.sunForm.sdmEncKeyHex,
          sdmMacKeyHex: this.ntag424Form.sdmMacKeyHex || this.sunForm.sdmMacKeyHex,
        });
        this.notify(this.sunResult.cmacVerified === false ? 'SUN CMAC mismatch!' : 'Decrypted NTAG 424 DNA SUN PICCData', this.sunResult.cmacVerified === false ? 'err' : 'ok');
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async formatValueBlock() {
      if (!window.confirm(`WARNING: Format MIFARE Classic Block ${this.vbForm.block} as a Value Block with initial value ${this.vbForm.value}? Existing data in this block will be overwritten.`)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await tags.formatValueBlock(this.vbForm.block, this.vbForm.value, {
          backupAddr: this.vbForm.backupAddr, keyHex: this.vbForm.keyHex, keyType: this.vbForm.keyType,
        });
        this.notify(`Formatted Block ${r.block} as Value Block = ${r.value}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async writeMifareBlockAction() {
      if (this.multiTargets && this.multiTargets.length > 1) { this.notify('Multiple tags detected on coil — leave only 1 card on the reader before writing.', 'err'); return; }
      const blk = this.mfcBlockForm.block;
      const isTrailer = (blk < 128 && blk % 4 === 3) || (blk >= 128 && (blk - 128) % 16 === 15);
      const warn = isTrailer
        ? `DANGER: Block ${blk} is a SECTOR TRAILER! Writing invalid access bits (C1/C2/C3) will PERMANENTLY LOCK OUT this sector.\n\nProceed with writing ${this.mfcBlockForm.hex}?`
        : `WARNING: Overwrite MIFARE Classic Block ${blk} (${this.mfcBlockForm.useGen1a ? 'Gen1a Backdoor' : 'Key ' + this.mfcBlockForm.keyType}) with:\n${this.mfcBlockForm.hex}\n\nContinue?`;
      if (!window.confirm(warn)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        if (this.mfcBlockForm.useGen4) {
          const r = await tags.writeGen4Block(blk, this.mfcBlockForm.hex, { passwordHex: this.magicForm.gen4PasswordHex });
          this.notify(`Wrote Block ${r.block} via Gen4 GTU`);
        } else if (this.mfcBlockForm.useGen1a) {
          const r = await writeGen1aBlock(driver, blk, this.mfcBlockForm.hex);
          this.notify(`Wrote Block ${r.block} via Gen1a Backdoor`);
        } else {
          const r = await tags.writeMifareBlock(blk, this.mfcBlockForm.hex, {
            keyHex: this.mfcBlockForm.keyHex, keyType: this.mfcBlockForm.keyType, allowTrailer: isTrailer,
          });
          this.notify(`Wrote MIFARE Block ${r.block}`);
        }
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async modifyValueBlock(op) {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await tags.modifyValueBlock(this.vbForm.block, op, this.vbForm.delta, {
          keyHex: this.vbForm.keyHex, keyType: this.vbForm.keyType,
        });
        this.notify(`Block ${r.block} ${op}(${r.delta}) -> Value = ${r.value}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    // MIFARE Ultralight C (3DES) & MIFARE Ultralight AES (AES-128 + CMAC_PROT)
    async setUltralightCKey() {
      if (this.multiTargets && this.multiTargets.length > 1) { this.notify('Multiple tags detected on coil — leave only 1 tag on the reader before updating keys.', 'err'); return; }
      if (this.ulcForm.mode === 'ulaes') {
        const protRead = Number(this.ulcForm.auth1) === 0;
        const msg = `WARNING: Updating MIFARE Ultralight AES DataProtKey (pages 48-51), AUTH0=${this.ulcForm.auth0}, PROT=${protRead ? 'Read+Write' : 'Write-Only'}, CMAC_PROT=${this.ulcForm.cmacProt ? 'ON' : 'OFF'}.\n\nIf you lose the new 16-byte AES key (${this.ulcForm.newAesKeyHex}), protected pages will be PERMANENTLY INACCESSIBLE. Continue?`;
        if (!window.confirm(msg)) return;
        await this._stopEmuIfRunning();
        this.busy = true;
        try {
          const r = await tags.setUltralightAesKey({
            currentKeyHex: this.ulcForm.aesKeyHex,
            newDataProtKeyHex: this.ulcForm.newAesKeyHex,
            auth0: this.ulcForm.auth0,
            protectRead: protRead,
            cmacProt: Boolean(this.ulcForm.cmacProt),
          });
          this.ulcForm.aesKeyHex = this.ulcForm.newAesKeyHex;
          this.notify(`Updated Ultralight AES DataProtKey (AUTH0=${r.auth0}, CMAC_PROT=${r.cmacProt ? 'ON' : 'OFF'})`);
        } catch (e) { this.notify(e.message, 'err'); }
        finally { this.busy = false; }
        return;
      }
      const msg = `WARNING: Updating MIFARE Ultralight C 3DES Key (pages 44-47) and AUTH0=${this.ulcForm.auth0}, AUTH1=${this.ulcForm.auth1}.\n\nIf you lose the new 3DES key (${this.ulcForm.newKeyHex}), protected pages will be PERMANENTLY INACCESSIBLE. Continue?`;
      if (!window.confirm(msg)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await tags.setUltralightCKey(this.ulcForm.newKeyHex, {
          auth0: this.ulcForm.auth0, auth1: this.ulcForm.auth1, currentKeyHex: this.ulcForm.keyHex,
        });
        this.ulcForm.keyHex = this.ulcForm.newKeyHex;
        this.notify(`Updated Ultralight C 3DES key (AUTH0=${r.auth0}, AUTH1=${r.auth1})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    // Magic Card (Gen1a / Gen2 CUID) Block 0 UID Writer & Backdoor Dump
    async probeGen1a() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await unlockGen1aMagic(driver);
        this.notify(r.unlocked ? `Gen1a Magic Card detected! (${r.reason})` : `Not a Gen1a card: ${r.reason}`, r.unlocked ? 'ok' : 'info');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async dumpGen1aBackdoor() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const raw1k = await readGen1aBackdoorDump(driver);
        const dumped = importRawBinary(raw1k, 'gen1a-backdoor.mfd');
        this._activateReadTag(dumped, { pauseAutoRead: true });
        this.tab = 'read';
        this.notify(`Dumped 64 blocks via Gen1a backdoor (UID=${dumped.uid})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    _collectMagicSector0Keys() {
      const extra = [...(this.customKeys || [])];
      if (this.lastTag && Array.isArray(this.lastTag.sectors) && this.lastTag.sectors.length) {
        const s0 = this.lastTag.sectors.find((s) => s.sector === 0) || this.lastTag.sectors[0];
        if (s0 && s0.key_a) extra.push(s0.key_a);
        if (s0 && s0.key_b) extra.push(s0.key_b);
        if (s0 && Array.isArray(s0.blocks)) {
          const tr = s0.blocks.find((b) => b.is_trailer || b.block === 3);
          if (tr && tr.hex) {
            const raw = tr.hex.replace(/\s+/g, '');
            if (raw.length === 32 && !raw.includes('?')) {
              extra.push(raw.slice(0, 12));
              extra.push(raw.slice(20, 32));
            }
          }
        }
      }
      return extra;
    },
    async autoDetectMagicCard() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await tags.probeMagicCard({
          gen4PasswordHex: this.magicForm.gen4PasswordHex,
          keyHex: this.magicForm.keyHex,
          keyBHex: this.magicForm.keyBHex,
          candidateKeys: this._collectMagicSector0Keys(),
          testBlock0Write: true,
        });
        this.magicProbeResult = r;
        this.unbrickProbe = r;
        if (r.detected === 'gen4' || r.detected === 'gen3' || r.detected === 'gen1a' || r.detected === 'gen2') {
          this.magicForm.mode = r.detected;
          if (r.matchedKeyHex && r.matchedKeyType === 'B' && !this.magicForm.keyBHex) {
            this.magicForm.keyBHex = r.matchedKeyHex;
          }
          this.notify(`Detected ${r.label}`, 'ok');
        } else if (r.isBricked) {
          this.cloneCardsOpen['clone_unbrick'] = true;
          this.notify(`${r.label} — opened Card #17 Unbricker`, 'err');
        } else {
          this.notify(r.detail || 'Standard MIFARE Classic or Locked FUID (Block 0 read-only)', 'info');
        }
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async probeBrickedOrMagicCard() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await tags.probeMagicCard({
          gen4PasswordHex: this.unbrickForm.gen4PasswordHex,
          keyHex: this.unbrickForm.keyHex,
          keyBHex: this.unbrickForm.keyBHex,
          candidateKeys: this._collectMagicSector0Keys(),
          testBlock0Write: true,
        });
        this.unbrickProbe = r;
        this.magicProbeResult = r;
        if (r.uid) {
          const clean = r.uid.replace(/\s+/g, '');
          if ((clean.length === 8 || clean.length === 14) && !clean.startsWith('88')) {
            this.unbrickForm.targetUidHex = clean;
          }
        }
        this.notify(r.detail || r.label, r.isBricked ? 'err' : 'ok');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    prefillUnbrickFromLoadedTag() {
      if (!this.lastTag) {
        this.notify('Load or scan the original source tag dump in the Read tab first', 'err');
        return;
      }
      const cleanUid = String(this.lastTag.uid_compact || this.lastTag.uid || '').replace(/\s+/g, '').toUpperCase();
      if (cleanUid.length === 8 || cleanUid.length === 14) {
        this.unbrickForm.targetUidHex = cleanUid;
      }
      if (this.lastTag.sectors && this.lastTag.sectors.length) {
        const s0 = this.lastTag.sectors.find((s) => s.sector === 0) || this.lastTag.sectors[0];
        if (s0 && Array.isArray(s0.blocks)) {
          const b0 = s0.blocks.find((b) => b.block === 0);
          if (b0 && b0.hex && b0.hex.replace(/\s+/g, '').length === 32) {
            const b0Clean = b0.hex.replace(/\s+/g, '').toUpperCase();
            const b0Bytes = parseHex(b0Clean);
            if (b0Bytes.length === 16 && ((b0Bytes[0] ^ b0Bytes[1] ^ b0Bytes[2] ^ b0Bytes[3]) & 0xFF) === b0Bytes[4]) {
              this.unbrickForm.rawBlock0Hex = b0Clean;
              this.unbrickForm.sakHex = b0Clean.slice(10, 12);
              this.unbrickForm.atqaHex = b0Clean.slice(12, 16);
            }
          }
          const tr = s0.blocks.find((b) => b.is_trailer || b.block === 3);
          if (tr && tr.hex) {
            const trClean = tr.hex.replace(/\s+/g, '').toUpperCase();
            if (trClean.length === 32 && !trClean.includes('?')) {
              this.unbrickForm.keyHex = trClean.slice(0, 12);
              this.unbrickForm.keyBHex = trClean.slice(20, 32);
            }
          }
        }
        if (s0 && s0.key_a && !s0.key_a.includes('?')) this.unbrickForm.keyHex = s0.key_a.replace(/\s+/g, '').toUpperCase();
        if (s0 && s0.key_b && !s0.key_b.includes('?')) this.unbrickForm.keyBHex = s0.key_b.replace(/\s+/g, '').toUpperCase();
      }
      this.notify('Copied UID, Block 0, and Sector 0 Key A / Key B from loaded Read-tab dump into Unbricker');
    },
    async runUnbrickMagicCard() {
      if (this.multiTargets && this.multiTargets.length > 1) {
        this.notify('Multiple tags detected — place only the single bricked card on the reader coil.', 'err');
        return;
      }
      const msg = `UNBRICK & RESTORE BLOCK 0:

Strategy: ${this.unbrickForm.strategy.toUpperCase()}
Target UID: ${this.unbrickForm.targetUidHex}
SAK: ${this.unbrickForm.sakHex}  ATQA: ${this.unbrickForm.atqaHex}${this.unbrickForm.rawBlock0Hex ? ('\nExact 16B Block 0: ' + this.unbrickForm.rawBlock0Hex) : ''}

Field532 will temporarily override PN532 RATS/anticollision/parity CIU registers, rewrite valid BCC/SAK/UID bytes, and restore standard reader framing. Continue?`;
      if (!window.confirm(msg)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      this.unbrickResult = null;
      try {
        const res = await tags.unbrickMagicTag({
          ...this.unbrickForm,
          candidateKeys: this._collectMagicSector0Keys(),
        });
        this.unbrickResult = res;
        this.notify(`Unbricked via ${res.method}! Active UID=${res.uid}`);
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },
    async dumpGen4MagicAction() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const dumped = await tags.dumpGen4Magic({
          passwordHex: this.magicForm.gen4PasswordHex,
          totalBlocks: 64,
        });
        this._activateReadTag(dumped, { pauseAutoRead: true });
        this.tab = 'read';
        this.notify(`Dumped 64 blocks via Gen4 GTU password command (UID=${dumped.uid})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async configureGen4GtuAction() {
      if (!window.confirm(`Apply Gen4 GTU configuration (UID Length = ${this.magicForm.gen4UidLen}B, Shadow Mode = ${this.magicForm.gen4ShadowMode}) using password ${this.magicForm.gen4PasswordHex}?`)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        await tags.configureGen4Magic({
          passwordHex: this.magicForm.gen4PasswordHex,
          uidLength: Number(this.magicForm.gen4UidLen) || 4,
          shadowMode: Number(this.magicForm.gen4ShadowMode) || 0,
        });
        this.notify(`Updated Gen4 GTU configuration (${this.magicForm.gen4UidLen}B UID, Shadow=${this.magicForm.gen4ShadowMode})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async writeMagicBlock0() {
      if (this.multiTargets && this.multiTargets.length > 1) { this.notify('Multiple tags detected on coil — leave only 1 Magic Card on the reader before writing Block 0.', 'err'); return; }
      const msg = `DANGER: Rewriting Block 0 on a ${this.magicForm.mode.toUpperCase()} Magic Card!\n\nNew UID: ${this.magicForm.uidHex}\nSAK: ${this.magicForm.sakHex}  ATQA: ${this.magicForm.atqaHex}\n(BCC checksum is auto-calculated)\n\nWriting Block 0 to an OTP FUID card or an incompatible card can PERMANENTLY BRICK the card. Continue?`;
      if (!window.confirm(msg)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await writeMagicUid(driver, {
          ...this.magicForm,
          candidateKeys: this._collectMagicSector0Keys(),
        });
        const keyNote = r.authKeyTypeUsed ? ` via Key ${r.authKeyTypeUsed}` : '';
        this.notify(`Wrote ${r.mode.toUpperCase()} Block 0${keyNote}! UID=${r.uid}${r.bcc ? (', BCC=' + r.bcc) : ''}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    fetchLockPreview() {
      this.lockPreview = tags.previewLock(this.lastTag ? this.lastTag.chip : 'NTAG215');
    },

    async lockTag() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.lockTag({
          confirmIrreversible: true,
          confirmPhrase: this.lockPhrase,
          passwordHex: this.pwdForm.currentPassword,
          ulcKeyHex: (this.ulcForm.activeForReadWrite && this.ulcForm.mode !== 'ulaes') ? this.ulcForm.keyHex : '',
          ntag224KeyHex: this.activeNtag224KeyHex({ forWrite: true }),
        });
        this.notify(`Permanently locked ${res.chip}`, 'info');
        this.lockArmed = false;
        this.lockPhrase = '';
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    // Emulation
    async emulateLastTag() {
      this.emuSource = 'last_tag';
      if (this.lastTag && this.lastTag.uid_compact) this.emuUid = this.lastTag.uid_compact.slice(-6);
      this.tab = 'emulate';
      await this.startEmulation();
    },

    async emulateWriteRecords() {
      this.emuSource = 'write_tab';
      this.tab = 'emulate';
      await this.startEmulation();
    },

    async startEmulation() {
      if (!this.connected) { this.notify('Connect a PN532 reader first', 'err'); return; }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      try {
        let ndefBytes = new Uint8Array(0);
        if (this.emuSource === 'write_tab') ndefBytes = encodeRecords(this.writeRecords);
        else if (this.emuSource === 'custom_hex') ndefBytes = parseHex(this.emuCustomHex);
        else if (this.lastTag && this.lastTag.ndef_hex) ndefBytes = parseHex(this.lastTag.ndef_hex);
        await emulator.start(ndefBytes, {
          protocol: this.emuProtocol,
          uidHex: this.emuUid,
          writable: this.emuWritable,
          felicaIdmHex: this.emuFelicaIdm,
          felicaPmmHex: this.emuFelicaPmm,
        });
        this.notify(this.emuProtocol === 'felica'
          ? 'FeliCa target emulation active (custom 8-byte IDm + PMm)!'
          : 'Type 4 Tag emulation active - tap your phone to the PN532!');
      } catch (e) { this.notify(e.message, 'err'); }
    },

    async stopEmulation() {
      await emulator.stop();
      this.notify('Card emulation stopped', 'info');
    },

    // Terminal (PN532 Payload | ISO 7816-4 APDU | Raw Serial)
    async sendTerminal() {
      if (!this.connected || this.busy) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      const ts = new Date().toTimeString().slice(0, 8);
      try {
        const data = parseHex(this.termHex);
        if (!data.length) throw new Error('Command hex cannot be empty');
        if (this.termMode === 'raw') {
          const rx = await driver.sendRawBytes(data);
          this.termHistory.unshift({ ts, ok: true, tx_hex: fmtHex(data), rx_hex: fmtHex(rx), decoded: `Raw ${rx.length} byte(s) received` });
        } else if (this.termMode === 'raw_14443a') {
          const r = await sendRawIso14443A(driver, this.termHex, {
            txCrc: this.termRawTxCrc,
            rxCrc: this.termRawRxCrc,
            txLastBits: this.termRawTxLastBits,
          });
          this.termHistory.unshift({
            ts, ok: r.status === 0, tx_hex: fmtHex(data), rx_hex: r.dataHex,
            decoded: `Raw 14443-A (TxCRC=${this.termRawTxCrc ? 1 : 0}, RxCRC=${this.termRawRxCrc ? 1 : 0}, Bits=${this.termRawTxLastBits}) -> ${r.statusText}`,
          });
        } else if (this.termMode === 'apdu') {
          const res = await tags.sendApdu(this.termHex, { selectFirst: this.termSelectCard });
          const tlvPart = res.tlvSummary ? ` | TLV: ${res.tlvSummary}` : '';
          this.termHistory.unshift({
            ts, ok: res.ok, tx_hex: fmtHex(data),
            rx_hex: `${res.dataHex}${res.dataHex ? ' ' : ''}[SW=${res.swHex}]`,
            decoded: `APDU SW=${res.swHex} (${res.swText})${tlvPart}`,
          });
        } else {
          const cmd = data[0];
          const frame = buildPn532Frame(data);
          const resp = await driver.sendCommand(cmd, data.slice(1), { timeoutMs: 1500 });
          const name = COMMAND_NAMES[cmd] || `0x${cmd.toString(16).toUpperCase()}`;
          const statusCmds = [CMD_IN_DATA_EXCHANGE, CMD_IN_COMMUNICATE_THRU, CMD_TG_GET_DATA, CMD_TG_SET_DATA, CMD_IN_RELEASE, CMD_IN_DESELECT, CMD_IN_SELECT];
          const note = (resp.length && statusCmds.includes(cmd)) ? ` | Status: ${errorName(resp[0])}` : '';
          this.termHistory.unshift({ ts, ok: true, tx_hex: fmtHex(frame), rx_hex: fmtHex(resp), decoded: `${name} -> 0x${((cmd + 1) & 0xFF).toString(16).toUpperCase()} (${resp.length}B)${note}` });
        }
      } catch (e) {
        this.termHistory.unshift({ ts, ok: false, tx_hex: this.termHex, rx_hex: '', decoded: e.message });
      } finally { this.busy = false; }
    },

    // Logs
    filteredLogs() {
      const q = this.logSearch.trim().toLowerCase();
      return this.logs.filter((e) => {
        if (this.logCat && e.category !== this.logCat) return false;
        if (!q) return true;
        return (e.summary || '').toLowerCase().includes(q)
          || (e.txHex || '').toLowerCase().includes(q)
          || (e.rxHex || '').toLowerCase().includes(q);
      });
    },
    logPillClass(lvl) {
      if (lvl === 'error') return 'pill-red';
      if (lvl === 'warn') return 'pill-amber';
      if (lvl === 'tag') return 'pill-green';
      if (lvl === 'emu') return 'pill-purple';
      return 'pill-blue';
    },
    clearLogs() { log.clear(); },

    // Import / Export (Universal: Field532 JSON, Flipper .nfc, Raw .bin/.mfd/.ndef)
    exportLogs() { this.downloadBlob(JSON.stringify(this.logs, null, 2), 'field532-log.json', 'application/json'); },
    exportLogsPcap() {
      if (!this.logs.length) { this.notify('No logged wire frames to export', 'err'); return; }
      const pcap = buildPcapFromLogs(this.logs);
      this.downloadBlob(pcap, `field532-capture-${new Date().toISOString().slice(0, 10)}.pcap`, 'application/vnd.tcpdump.pcap');
      this.notify(`Exported Wireshark .pcap (${pcap.length.toLocaleString()} bytes)`);
    },

    // --- External Reader Interrogator & APDU Honeypot ---
    async startReaderHoneypot() {
      if (!this.connected) return;
      await this._stopEmuIfRunning();
      this.autoRead = false;
      try {
        await honeypot.start({ mode: this.honeypotMode, uidHex: this.honeypotUid, rulesText: this.honeypotRulesText });
        this.notify('External Reader Protocol Analyzer active - present PN532 to an external reader or phone', 'info');
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async stopReaderHoneypot() {
      await honeypot.stop();
      this.notify('External Reader Protocol Analyzer stopped', 'info');
    },
    clearReaderHoneypot() {
      honeypot.clear();
      this.notify('Cleared captured reader sessions', 'info');
    },
    exportHoneypotReport() {
      this.downloadBlob(formatHoneypotReport(this.honeypotState.sessions), 'field532-reader-interrogation.txt', 'text/plain');
    },
    exportHoneypotJson() {
      this.downloadBlob(JSON.stringify(this.honeypotState, null, 2), 'field532-reader-interrogation.json', 'application/json');
    },

    // --- Forensic Case Workspace, Badge Fleet, Sealed Bundles, Air-Gap & Zeroize ---
    addCurrentTagToFleet() {
      if (!this.lastTag) { this.notify('Scan a tag first before adding to Case Fleet', 'err'); return; }
      const slotSuffix = this.lastTag.bundle_source ? ` · Slot #${this.lastTag.bundle_source.slot_index + 1}` : '';
      const label = `Card #${this.caseFleet.length + 1} (${this.lastTag.chip}${slotSuffix})`;
      this.caseFleet.push({
        id: Date.now() + Math.random(),
        label,
        addedUtc: new Date().toISOString(),
        tag: JSON.parse(exportTagJson(this.lastTag)),
      });
      this.fleetAudit = analyzeBadgeFleet(this.caseFleet);
      this.notify(`Added ${this.lastTag.uid || this.lastTag.chip} to Case Fleet (${this.caseFleet.length} total)`);
    },
    removeFleetItem(idx) {
      this.caseFleet.splice(idx, 1);
      this.fleetAudit = this.caseFleet.length ? analyzeBadgeFleet(this.caseFleet) : null;
    },
    loadFleetItemToRead(idx) {
      const item = this.caseFleet[idx];
      if (!item || !item.tag) return;
      const cloned = importTagJson(JSON.parse(JSON.stringify(item.tag)));
      this._activateReadTag(cloned, { pauseAutoRead: true, preserveDecrypted: true });
      this.tab = 'read';
      this.notify(`Loaded ${item.label} into Read tab`, 'info');
    },
    exportSealedCaseBundle() {
      const bundle = buildSealedEvidenceBundle({
        caseId: this.caseMeta.caseId,
        analyst: this.caseMeta.analyst,
        notes: this.caseMeta.notes,
        deviceInfo: { firmware: this.firmware, connectionLabel: this.connectionLabel, transportMode: this.transportMode },
        selfTestReport: this.selfTestReport,
        fleetTags: this.caseFleet,
        forensicsReport: this.forensicsResult,
        honeypotSessions: this.honeypotState.sessions,
        logs: this.logs,
      });
      const slug = (bundle.payload.case_meta.case_id || 'case').replace(/[^a-zA-Z0-9_-]/g, '_');
      this.downloadBlob(JSON.stringify(bundle, null, 2), `field532-evidence-${slug}.json`, 'application/json');
      this.notify(`Exported SHA-256 Sealed Bundle (${bundle.integrity.payload_sha256.slice(0, 12)}…)`);
    },
    verifySealedBundleFile(ev) {
      const f = ev.target.files[0];
      if (!f) return;
      const rd = new FileReader();
      rd.onload = () => {
        try {
          const res = verifySealedEvidenceBundle(rd.result);
          this.bundleVerifyResult = res;
          this.notify(res.valid ? `SEAL VALID: SHA-256 verified for ${res.caseId}` : 'TAMPER DETECTED: SHA-256 mismatch!', res.valid ? 'ok' : 'err');
        } catch (e) { this.notify(e.message, 'err'); }
      };
      rd.readAsText(f);
      ev.target.value = '';
    },
    async runAirGapCheck() {
      this.airGapAudit = await runAirGapAudit();
      this.notify(this.airGapAudit.verdict, this.airGapAudit.airGapPass ? 'ok' : 'info');
    },
    async zeroizeLabSession() {
      if (!window.confirm('ZEROIZE LAB SESSION?\n\nThis permanently wipes all locally saved custom MIFARE keys, NDEF profiles, Case Fleet dumps, Activity Logs, Forensics reports, Honeypot sessions, and Terminal history from this browser. Continue?')) return;
      this.autoRead = false;
      await this._stopAllBackgroundLoops();
      for (const k of [PROFILES_KEY, WELCOME_KEY, CUSTOM_KEYS_STORAGE, KEY_VAULT_STORAGE_KEY]) {
        try { localStorage.removeItem(k); } catch {}
      }
      keyVault.clear();
      activeBundleBytes = null;
      this.importedBundle = null;
      this.bundleSearch = '';
      this.keyVaultEntries = [];
      this.showKeyVaultPanel = false;
      this.showDecryptedPages = false;
      this.memViewPlaintext = false;
      this.customKeys = [];
      this.profiles = [];
      this.keyScanCustomKeys = [];
      this.keyScanCustomName = '';
      this.keyScanCustomPaste = '';
      this.keyScanResult = null;
      this.keyScanProgress = null;
      this.lastTag = null;
      this.compareTag = null;
      this.tagDiff = null;
      this.inspected = null;
      this.inspectPinned = false;
      this.inspectActiveKey = '';
      this._structuredCacheKey = '';
      this._structuredCacheSections = [];
      this.multiTargets = [];
      this.writeRecords = [];
      this.termHistory = [];
      this.caseFleet = [];
      this.fleetAudit = null;
      this.bundleVerifyResult = null;
      this.forensicsResult = null;
      this.selfTestReport = null;
      this.kdfResult = null;
      this.ntag22xForm.sunKeyHex = NTAG22X_ZERO_KEY_HEX;
      this.ntag22xForm.aesKeyHex = NTAG22X_ZERO_KEY_HEX;
      this.ntag22xForm.activeForReadWrite = false;
      this.ntag22xForm.passwordHex = '';
      this.ntag22xKeyWrite = { newSunKeyHex: '', newAesKeyHex: '', newPasswordHex: '', newPackHex: '0000', lockSunKey: false, lockAesKey: false };
      this.ntag22xAuthTestResult = null;
      this.ntag22xTestTap = null;
      this.ntag22xVerifyUrl = '';
      this.ntag22xVerifyResult = null;
      this.ntag22xReplayMap = {};
      this.ntag22xSimLastTap = null;
      this.ntag424Form.authKeyHex = NTAG424_ZERO_KEY_HEX;
      this.ntag424Form.sdmEncKeyHex = NTAG424_ZERO_KEY_HEX;
      this.ntag424Form.sdmMacKeyHex = NTAG424_ZERO_KEY_HEX;
      this.ntag424KeyRot = { keyNo: 0, oldKeyHex: NTAG424_ZERO_KEY_HEX, newKeyHex: '', keyVersion: 1 };
      this.ntag424TestTap = null;
      this.ntag424RealUidResult = null;
      this.ntag424VerifyUrl = '';
      this.ntag424ReplayMap = {};
      this.ntag424SimLastTap = null;
      this.sunResult = null;
      this.bacForm = { docNumber: '', dob: '', expiry: '' };
      this.bacDerived = null;
      this.bacAuthResult = null;
      this.seqResult = null;
      this.timingResult = null;
      this.shmooResult = null;
      this.perimEvents = [];
      honeypot.clear();
      log.clear();
      tags.lastReadTag = null;
      this.notify('Lab session zeroized - all local keys, dumps, and logs wiped', 'info');
    },

    // --- Offline KDF / Key Diversification Workbench ---
    computeKdfKey() {
      try {
        const uidHex = this.kdfForm.uidHex || (this.lastTag ? this.lastTag.uid_compact : '');
        this.kdfResult = deriveDiversifiedMifareKey({
          method: this.kdfForm.method,
          masterKeyHex: this.kdfForm.masterKeyHex,
          uidHex,
          aidHex: this.kdfForm.aidHex,
          systemIdHex: this.kdfForm.systemIdHex,
          sector: Number(this.kdfForm.sector) || 0,
        });
        this.notify(`Derived ${this.kdfResult.method} key (${this.kdfResult.mifare6Hex})`);
      } catch (e) { this.notify(e.message, 'err'); }
    },
    addKdfKeyToRead() {
      if (!this.kdfResult || !this.kdfResult.mifare6Hex) return;
      const k = this.kdfResult.mifare6Hex;
      if (!this.customKeys.includes(k)) {
        this.customKeys.unshift(k);
        localStorage.setItem(CUSTOM_KEYS_STORAGE, JSON.stringify(this.customKeys));
      }
      this.notify(`Added derived 6B key ${k} to Read custom keys`);
    },

    // --- NTAG 424 DNA Provisioner, SUN Verifier & Tap Simulator ---
    onNtag424PresetChange() {
      const p = this.ntag424Form.preset;
      if (p === 'locked_enc') {
        this.ntag424Form.accessHex = '00E0';
        if (this.ntag424Form.sdmMetaReadKeyNo === 0x0E) this.ntag424Form.sdmMetaReadKeyNo = 0;
        if (!this.ntag424Form.urlTemplate.includes('{PICC}')) {
          this.ntag424Form.urlTemplate = 'https://example.com/tap?p={PICC}&c={CMAC}';
        }
      } else if (p === 'open_enc') {
        this.ntag424Form.accessHex = 'E0EE';
        if (this.ntag424Form.sdmMetaReadKeyNo === 0x0E) this.ntag424Form.sdmMetaReadKeyNo = 0;
        if (!this.ntag424Form.urlTemplate.includes('{PICC}')) {
          this.ntag424Form.urlTemplate = 'https://example.com/tap?p={PICC}&c={CMAC}';
        }
      } else if (p === 'locked_plain' || p === 'open_plain') {
        this.ntag424Form.accessHex = p === 'locked_plain' ? '00E0' : 'E0EE';
        this.ntag424Form.sdmMetaReadKeyNo = 0x0E;
        if (this.ntag424Form.macInputScope === 'empty_sv2') this.ntag424Form.macInputScope = 'dynamic_span';
        if (this.ntag424Form.urlTemplate.includes('{PICC}') || (!this.ntag424Form.urlTemplate.includes('{UID}') && !this.ntag424Form.urlTemplate.includes('{CTR}'))) {
          this.ntag424Form.urlTemplate = 'https://example.com/tap?uid={UID}&ctr={CTR}&c={CMAC}';
        }
      }
    },

    ntag424ComputedTemplate() {
      try {
        const built = buildNtag424SunTemplate({
          urlTemplate: this.ntag424Form.urlTemplate,
          accessHex: this.ntag424Form.accessHex,
          sdmMetaReadKeyNo: Number(this.ntag424Form.sdmMetaReadKeyNo),
          sdmFileReadKeyNo: Number(this.ntag424Form.sdmFileReadKeyNo),
          macInputScope: this.ntag424Form.macInputScope,
        });
        return { ok: true, built, error: '' };
      } catch (e) {
        return { ok: false, built: null, error: e.message };
      }
    },

    ntag424TemplateSummary() {
      const c = this.ntag424ComputedTemplate();
      if (!c.ok) return `Template check: ${c.error}`;
      const b = c.built;
      const metaPart = b.isPlainMeta
        ? `${b.uidOffset !== null ? ('UIDOffset=' + b.uidOffset) : ''}${b.uidOffset !== null && b.ctrOffset !== null ? ' · ' : ''}${b.ctrOffset !== null ? ('CtrOffset=' + b.ctrOffset) : ''}`
        : `PICCDataOffset=${b.piccDataOffset}`;
      const ttPart = (b.hasTt && b.ttStatusOffset !== null && b.ttStatusOffset !== undefined)
        ? ` · TTStatusOff=${b.ttStatusOffset}`
        : '';
      const macPart = b.hasCmac
        ? ` · MACIn=${b.sdmMacInputOffset}..MAC=${b.sdmMacOffset}`
        : ' · No CMAC';
      return `File 02h: ${b.fileSize}/256B · Access ${b.accessHex} · ${metaPart}${ttPart}${macPart} · 0x5F Data: ${b.sdmSettings.cmdDataHex}`;
    },

    activeNtag224KeyHex({ forWrite = false } = {}) {
      const k = String(this.ntag22xForm?.aesKeyHex || '').replace(/\s+/g, '');
      if (this.ntag22xForm?.activeForReadWrite) return k;
      if (this.ulcForm?.mode === 'ulaes' && this.ulcForm?.activeForReadWrite) {
        return String(this.ulcForm.aesKeyHex || '').replace(/\s+/g, '');
      }
      if (forWrite && (this.writeShow224Key || Number(this.targetCapacity) === 208 || this.lastTag?.ntag22x?.supportsAesAuth || this.lastTag?.chip === 'MIFARE Ultralight AES')) {
        return this.lastTag?.chip === 'MIFARE Ultralight AES' && this.ulcForm?.aesKeyHex
          ? String(this.ulcForm.aesKeyHex).replace(/\s+/g, '')
          : k;
      }
      return '';
    },

    readTagProtectionLabel(tag) {
      if (!tag || !tag.password_protected) return '';
      const fs = tag.desfire?.ntag424?.ndefFileSettings;
      if (fs && fs.accessDecoded) {
        const w = fs.accessDecoded.writeKeyNo <= 4 ? `Key #${fs.accessDecoded.writeKeyNo}` : fs.accessDecoded.readWrite;
        return `EV2 Write Protected (${w} · ${fs.accessCompact})`;
      }
      if (tag.ultralight_aes) {
        return `AES-128${tag.ultralight_aes.cmacProt ? '+CMAC' : ''} (${tag.ultralight_aes.protReadWrite ? 'R/W' : 'Write'} · AUTH0=${tag.ultralight_aes.auth0})`;
      }
      if (tag.ntag22x && tag.ntag22x.supportsAesAuth) {
        return `AES-128 (${tag.ntag22x.protReadWrite ? 'R/W' : 'Write'} · AUTH0=${tag.auth0})`;
      }
      if (tag.chip === 'MIFARE Ultralight C') {
        return `3DES (AUTH0=${tag.auth0 ?? 48})`;
      }
      if (tag.desfire?.dfc && tag.desfire.dfc.keyCount > 0) {
        return `DESFire Keys (${tag.desfire.dfc.keyCount} Key(s))`;
      }
      if (tag.mifare) {
        return 'Crypto1 Sector Keys';
      }
      if (tag.auth0 !== null && tag.auth0 !== undefined) {
        return `Password (AUTH0=${tag.auth0})`;
      }
      return 'Key / Password Protected';
    },

    readTagProtectionTooltip(tag) {
      if (!tag || !tag.password_protected) return '';
      const fs = tag.desfire?.ntag424?.ndefFileSettings;
      if (fs && fs.accessDecoded) {
        return `NTAG 424 DNA File 02h (E104) AccessRights = ${fs.accessCompact}: unauthenticated phones can read NDEF freely (Read=${fs.accessDecoded.read}), while modifying NDEF requires AES-128 AuthenticateEV2First (0x71) with ${fs.accessDecoded.write} (Write) or ${fs.accessDecoded.readWrite} (ReadWrite).`;
      }
      if (tag.ultralight_aes) {
        return `MIFARE Ultralight AES 3-pass AES-128 mutual authentication (0x1A 0x00) active from Page ${tag.ultralight_aes.auth0} (${tag.ultralight_aes.protReadWrite ? 'PROT=1: reads & writes protected' : 'PROT=0: writes protected, reads open'}; CMAC_PROT=${tag.ultralight_aes.cmacProt ? 'ON (8-byte odd-truncated command/response MAC)' : 'OFF'}; AUTHLIM=${tag.ultralight_aes.authLim || '0 unlimited'}).`;
      }
      if (tag.ntag22x && tag.ntag22x.supportsAesAuth) {
        return `NTAG 224 DNA 3-pass AES-128 mutual authentication (0x1A 0x00) active from Page ${tag.auth0} (${tag.ntag22x.protReadWrite ? 'PROT=1: reads & writes protected' : 'PROT=0: writes protected, unauthenticated reads open'}; AUTH_LIM=${tag.ntag22x.authLim || '0 unlimited'}).`;
      }
      if (tag.ntag22x) {
        return `NTAG 223 DNA 32-bit PWD_AUTH (0x1B) protection active from Page ${tag.auth0} (${tag.ntag22x.protReadWrite ? 'PROT=1: reads & writes protected' : 'PROT=0: writes protected'}; AUTH_LIM=${tag.ntag22x.authLim || '0 unlimited'}).`;
      }
      if (tag.chip === 'MIFARE Ultralight C') {
        return `MIFARE Ultralight C 2-key 3DES-CBC mutual authentication (0x1A) active from Page ${tag.auth0 ?? '?'}.`;
      }
      if (tag.desfire?.dfc) {
        return `DFC credential contains ${tag.desfire.dfc.keyCount} exported DESFire application key(s) (${tag.desfire.dfc.piccAuthMode || 'AES / 3DES'}).`;
      }
      if (tag.mifare) {
        return 'MIFARE Classic sectors protected by 48-bit Crypto1 Key A / Key B and C1/C2/C3 sector trailer access bits.';
      }
      return `Type 2 PWD_AUTH protection active starting at Page ${tag.auth0 ?? '?'}.`;
    },

    ntag424KeyVersionsSummary(tag) {
      const kv = tag?.desfire?.ntag424?.keyVersions;
      if (!Array.isArray(kv) || !kv.length) return '';
      return kv.map((k) => `K${k.keyNo}=${k.version}`).join(' · ');
    },

    readSunPreview(tag) {
      const sunHits = tag?.desfire?.sun;
      if (!Array.isArray(sunHits) || !sunHits.length || !sunHits[0].url) return null;
      const hit = sunHits[0];
      try {
        const v = verifyNtag424SunUrl(hit.url, {
          sdmEncKeyHex: this.ntag424Form.sdmEncKeyHex,
          sdmMacKeyHex: this.ntag424Form.sdmMacKeyHex,
          macInputScope: 'auto',
          updateReplayState: false,
        });
        return { url: hit.url, params: hit.params || {}, verified: v, error: '' };
      } catch (e) {
        return { url: hit.url, params: hit.params || {}, verified: null, error: e.message };
      }
    },

    writeHasSunPlaceholders() {
      const re = /\{(PICC|CMAC|UID|CTR|TT|SUN|SUN_TT)\}/i;
      return (this.writeRecords || []).some((r) => {
        const s = `${r.prefix || ''}${r.uri || ''}${r.full_uri || ''}${r.text || ''}`;
        return re.test(s);
      });
    },

    writeSunPlaceholderTarget() {
      const re22x = /\{(SUN|SUN_TT|TT)\}|\{UID\}x\{CTR\}/i;
      const rePicc = /\{PICC\}/i;
      const joined = (this.writeRecords || [])
        .map((r) => `${r.prefix || ''}${r.uri || ''}${r.full_uri || ''}${r.text || ''}`)
        .join(' ');
      if (rePicc.test(joined)) return 'ntag424';
      if (re22x.test(joined)) return 'ntag22x';
      if (Number(this.targetCapacity) === 208 || (this.lastTag && this.lastTag.ntag22x)) return 'ntag22x';
      return 'ntag424';
    },

    openWriteRecordInSunProvisioner() {
      const target = this.writeSunPlaceholderTarget();
      const re = /\{(PICC|CMAC|UID|CTR|TT|SUN|SUN_TT)\}/i;
      const hit = (this.writeRecords || []).find((r) => re.test(`${r.prefix || ''}${r.uri || ''}${r.full_uri || ''}`));
      const full = hit ? (hit.full_uri || ((hit.prefix || '') + (hit.uri || ''))) : '';
      if (target === 'ntag22x') {
        if (full) {
          this.ntag22xForm.urlTemplate = full;
          if (/\{(TT|SUN_TT)\}/i.test(full) && !this.ntag22xForm.chip.includes('StatusDetect')) {
            this.ntag22xForm.chip = Number(this.targetCapacity) === 144 ? 'NTAG 223 DNA StatusDetect' : 'NTAG 224 DNA StatusDetect';
          }
        }
        this.ntag22xForm.prependLockTlv = Boolean(this.writePrependLockTlv);
        this.tab = 'clone';
        this.cloneCardsOpen.clone_mirror = true;
        this.mirrorCardMode = 'ntag22x';
        this.notify('Loaded URL template into Clone & Tools #6 NTAG 223/224 DNA SUN Provisioner', 'info');
        return;
      }
      if (full) {
        this.ntag424Form.urlTemplate = full;
        if (/\{(UID|CTR)\}/i.test(full) && !/\{PICC\}/i.test(full)) {
          this.ntag424Form.preset = 'locked_plain';
          this.onNtag424PresetChange();
        }
      }
      this.tab = 'clone';
      this.cloneCardsOpen.clone_ntag424 = true;
      this.notify('Loaded URL template into Clone & Tools #13 NTAG 424 DNA SUN Provisioner', 'info');
    },

    // --- NTAG 223 DNA / NTAG 224 DNA (and StatusDetect) Inspector, Provisioner, Verifier & Tap Simulator ---
    readNtag22xSunPreview(tag) {
      const sunHits = tag?.ntag22x?.sun;
      if (!Array.isArray(sunHits) || !sunHits.length || !sunHits[0].url) return null;
      const hit = sunHits[0];
      try {
        const v = verifyNtag22xSunUrl(hit.url, {
          sunKeyHex: this.ntag22xForm.sunKeyHex,
          updateReplayState: false,
        });
        return { url: hit.url, hit, verified: v, error: '' };
      } catch (e) {
        return { url: hit.url, hit, verified: null, error: e.message };
      }
    },

    inspectNtag22xMirrorStart() {
      const info = this.lastTag?.ntag22x;
      if (!this.lastTag || !info) return;
      if (info.mirrorEnabled && info.mirrorPage >= 4) {
        this.inspectType2(info.mirrorPage, info.mirrorByte || 0, true);
      } else {
        const cfg0 = (this.lastTag.pages || []).find((p) => p.region === 'config');
        this.inspectType2(cfg0 ? cfg0.page : 41, 0, true);
      }
      const el = document.getElementById('memory-explorer-card');
      if (el && typeof el.scrollIntoView === 'function') {
        el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    },

    openTagInNtag22xLab() {
      if (!this.lastTag) return;
      if (isNtag22xChip(this.lastTag.chip)) {
        this.ntag22xForm.chip = this.lastTag.chip;
      }
      if (this.lastTag.uid_compact && this.lastTag.uid_compact.length === 14) {
        this.ntag22xSimForm.uidHex = this.lastTag.uid_compact;
      }
      if (typeof this.lastTag.counter === 'number' && this.lastTag.counter >= 0) {
        this.ntag22xSimForm.counter = (this.lastTag.counter + 1) & 0xFFFFFF;
      }
      if (this.lastTag.ntag22x?.ttStatus?.mirrorAscii) {
        this.ntag22xSimForm.ttPreset = this.lastTag.ntag22x.ttStatus.mirrorAscii;
      }
      const sunHits = Array.isArray(this.lastTag.ntag22x?.sun) ? this.lastTag.ntag22x.sun : [];
      if (sunHits.length && sunHits[0].url) {
        this.ntag22xVerifyUrl = sunHits[0].url;
      } else {
        const uriRec = (this.lastTag.records || []).find((r) => r.full_uri || r.uri);
        if (uriRec) this.ntag22xVerifyUrl = uriRec.full_uri || uriRec.uri;
      }
      this.onNtag22xChipChange();
      this.tab = 'clone';
      this.cloneCardsOpen.clone_mirror = true;
      this.mirrorCardMode = 'ntag22x';
      if (this.ntag22xVerifyUrl) {
        try { this.verifyNtag22xUrlAction(); } catch {}
      }
      this.notify('Opened NTAG 223/224 DNA tag in Clone & Tools #6', 'info');
    },

    onNtag22xChipChange() {
      const hasSd = this.ntag22xForm.chip.includes('StatusDetect');
      const tpl = String(this.ntag22xForm.urlTemplate || '');
      if (hasSd && /\{UID\}x\{CTR\}x\{CMAC\}/i.test(tpl) && !/\{TT\}/i.test(tpl)) {
        this.ntag22xForm.urlTemplate = tpl.replace(/\{UID\}x\{CTR\}x\{CMAC\}/i, '{UID}x{CTR}x{TT}x{CMAC}');
      } else if (!hasSd && /\{UID\}x\{CTR\}x\{TT\}x\{CMAC\}/i.test(tpl)) {
        this.ntag22xForm.urlTemplate = tpl.replace(/\{UID\}x\{CTR\}x\{TT\}x\{CMAC\}/i, '{UID}x{CTR}x{CMAC}');
      }
    },

    ntag22xComputedTemplate() {
      try {
        const totalPages = this.ntag22xForm.chip.includes('224') ? 76 : 60;
        const auth0 = this.ntag22xForm.enableAuth0
          ? Math.max(4, Math.min(totalPages, Number(this.ntag22xForm.auth0Page) || 4))
          : totalPages;
        const built = buildNtag22xSunTemplate({
          urlTemplate: this.ntag22xForm.urlTemplate,
          chip: this.ntag22xForm.chip,
          prependLockTlv: Boolean(this.ntag22xForm.prependLockTlv),
          counterEn: true,
          auth0,
          protectRead: Boolean(this.ntag22xForm.enableAuth0 && this.ntag22xForm.protectRead),
          authLim: this.ntag22xForm.enableAuth0 ? (Number(this.ntag22xForm.authLim) || 0) : 0,
        });
        return { ok: true, built, error: '' };
      } catch (e) {
        return { ok: false, built: null, error: e.message };
      }
    },

    ntag22xTemplateSummary() {
      const c = this.ntag22xComputedTemplate();
      if (!c.ok) return `Template check: ${c.error}`;
      const b = c.built;
      const lockNote = b.lockTlvBytes ? ' (+5B Lock TLV 0x01)' : '';
      return `${b.chip}: ${b.tlvBytes.length}/${b.userCapacityBytes}B (${b.pagesUsed} pages${lockNote}) · MIRROR_PAGE=${b.mirrorPageHex} (Page ${b.mirrorPage}, Byte ${b.mirrorByte}) · Mirror=${b.mirrorLen}B · CFG_0=${b.cfg0Hex} · CFG_1=${b.cfg1Hex}`;
    },

    randomizeNtag22xKey(targetField) {
      if (targetField === 'newPasswordHex') {
        const b4 = new Uint8Array(4);
        crypto.getRandomValues(b4);
        this.ntag22xKeyWrite.newPasswordHex = fmtHex(b4).replace(/\s+/g, '');
        return;
      }
      const b16 = new Uint8Array(16);
      crypto.getRandomValues(b16);
      const hex32 = fmtHex(b16).replace(/\s+/g, '');
      if (targetField === 'newSunKeyHex') this.ntag22xKeyWrite.newSunKeyHex = hex32;
      else if (targetField === 'newAesKeyHex') this.ntag22xKeyWrite.newAesKeyHex = hex32;
    },

    async testNtag224AesAuthAction() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.testNtag224AesAuth({ keyHex: this.ntag22xForm.aesKeyHex });
        this.ntag22xAuthTestResult = res;
        this.notify(`NTAG 224 DNA 3-pass AES-128 mutual auth succeeded (${res.uid})`);
      } catch (e) {
        this.ntag22xAuthTestResult = null;
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },

    async provisionNtag22xAction() {
      const c = this.ntag22xComputedTemplate();
      if (!c.ok) { this.notify(c.error, 'err'); return; }
      const b = c.built;
      const newSun = String(this.ntag22xKeyWrite.newSunKeyHex || '').replace(/\s+/g, '').toUpperCase();
      const newAes = String(this.ntag22xKeyWrite.newAesKeyHex || '').replace(/\s+/g, '').toUpperCase();
      const newPwd = String(this.ntag22xKeyWrite.newPasswordHex || '').replace(/\s+/g, '').toUpperCase();
      const newPack = String(this.ntag22xKeyWrite.newPackHex || '0000').replace(/\s+/g, '').toUpperCase();
      const lockSun = Boolean(this.ntag22xKeyWrite.lockSunKey);
      const lockAes = Boolean(this.ntag22xKeyWrite.lockAesKey);

      if (newSun && !/^[0-9A-F]{32}$/.test(newSun)) {
        this.notify('New SUNCMAC_KEY must be 16 bytes (32 hex chars) or blank to keep existing key', 'err'); return;
      }
      if (newAes && !/^[0-9A-F]{32}$/.test(newAes)) {
        this.notify('New NTAG 224 AES_KEY must be 16 bytes (32 hex chars) or blank to keep existing key', 'err'); return;
      }
      if (newPwd && !/^[0-9A-F]{8}$/.test(newPwd)) {
        this.notify('New NTAG 223 PWD must be 4 bytes (8 hex chars) or blank to keep existing password', 'err'); return;
      }

      const writingKeys = Boolean(newSun || newAes || newPwd || lockSun || lockAes);
      const lockWarn = (lockSun || lockAes)
        ? '\nCRITICAL: Permanent key lock (LOCK_SUNCMAC_KEY / LOCK_AES_KEY) is checked - locked keys can NEVER be changed again!'
        : '';
      const warn = `Provision NTAG 223/224 DNA SUN Dynamic Mirror?\n\nTemplate: ${b.urlTemplate}\nAuto Offset: Page ${b.mirrorPage} (${b.mirrorPageHex}), Byte ${b.mirrorByte} (${b.mirrorLen}B mirror)\nAUTH0 Protection: ${this.ntag22xForm.enableAuth0 ? ('Enabled from Page ' + this.ntag22xForm.auth0Page + (this.ntag22xForm.protectRead ? ' (Read+Write)' : ' (Write-Only)')) : 'Disabled (Open)'}${writingKeys ? '\nKey Update: Local JSON key-backup receipt will download before writing.' : ''}${lockWarn}\n\nContinue?`;
      if (!window.confirm(warn)) return;

      if (writingKeys) {
        const receipt = {
          schema: 'field532-ntag22x-key-backup-v1',
          created_utc: new Date().toISOString(),
          target_uid: this.lastTag?.uid || 'pending-tap',
          selected_variant: this.ntag22xForm.chip,
          url_template: b.urlTemplate,
          new_suncmac_key_hex: newSun || '(unchanged)',
          new_ntag224_aes_key_hex: newAes || '(unchanged)',
          new_ntag223_pwd_hex: newPwd || '(unchanged)',
          new_ntag223_pack_hex: newPwd ? newPack : '(unchanged)',
          lock_suncmac_key: lockSun,
          lock_aes_key: lockAes,
        };
        this.downloadBlob(JSON.stringify(receipt, null, 2), `ntag22x-key-backup-${Date.now()}.json`, 'application/json');
      }

      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.provisionNtag22xSunTag({
          urlTemplate: this.ntag22xForm.urlTemplate,
          prependLockTlv: Boolean(this.ntag22xForm.prependLockTlv),
          currentPasswordHex: this.ntag22xForm.passwordHex,
          currentAesKeyHex: this.ntag22xForm.aesKeyHex,
          newSunKeyHex: newSun,
          newAesKeyHex: newAes,
          newPasswordHex: newPwd,
          newPackHex: newPack,
          auth0: this.ntag22xForm.enableAuth0 ? Number(this.ntag22xForm.auth0Page) : null,
          protectRead: Boolean(this.ntag22xForm.enableAuth0 && this.ntag22xForm.protectRead),
          authLim: this.ntag22xForm.enableAuth0 ? (Number(this.ntag22xForm.authLim) || 0) : 0,
          storeTtStatus: Boolean(this.ntag22xForm.storeTtStatus),
          lockSunKey: lockSun,
          lockAesKey: lockAes,
        });
        if (newSun) this.ntag22xForm.sunKeyHex = newSun;
        if (newAes) this.ntag22xForm.aesKeyHex = newAes;
        if (newPwd) this.ntag22xForm.passwordHex = newPwd;
        this.ntag22xForm.chip = res.chip;
        this.notify(`Provisioned ${res.chip} (${res.uid}) - MIRROR_PAGE=0x${res.mirrorPage.toString(16).toUpperCase().padStart(2, '0')}, Byte ${res.mirrorByte}`);
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },

    async disableNtag22xSunAction() {
      if (!window.confirm('Disable SUN dynamic ASCII mirroring (clear MIRROR_EN and MIRROR_PAGE) on the tapped NTAG 223/224 DNA tag?')) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.disableNtag22xSunTag({
          currentPasswordHex: this.ntag22xForm.passwordHex,
          currentAesKeyHex: this.ntag22xForm.aesKeyHex,
        });
        this.notify(`Disabled SUN ASCII mirroring on ${res.chip} (${res.uid})`);
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },

    generateNtag22xTestUrl() {
      try {
        const tap = generateNtag22xSunTap({
          urlTemplate: this.ntag22xForm.urlTemplate,
          chip: this.ntag22xForm.chip,
          uidHex: this.ntag22xSimForm.uidHex || '043302218D3D00',
          counter: this.ntag22xTestCounter,
          ttAscii: this.ntag22xSimForm.ttPreset || 'CC00000000',
          sunKeyHex: this.ntag22xForm.sunKeyHex,
          prependLockTlv: Boolean(this.ntag22xForm.prependLockTlv),
        });
        this.ntag22xTestTap = tap;
        this.ntag22xTestCounter = (tap.counter + 1) & 0xFFFFFF;
        this.notify(`Generated ${tap.chip} SUN test URL (Counter #${tap.counter})`);
      } catch (e) {
        this.notify(e.message, 'err');
      }
    },

    pipeNtag22xTestUrlToVerifier() {
      if (!this.ntag22xTestTap) return;
      this.ntag22xVerifyUrl = this.ntag22xTestTap.url;
      this.verifyNtag22xUrlAction();
    },

    verifyNtag22xUrlAction() {
      try {
        const res = verifyNtag22xSunUrl(this.ntag22xVerifyUrl, {
          sunKeyHex: this.ntag22xForm.sunKeyHex,
          replayState: this.ntag22xReplayMap,
          updateReplayState: true,
        });
        this.ntag22xVerifyResult = res;
        if (!res.cmacVerified) {
          this.notify('NTAG 22x SUN-CMAC INVALID - check SUNCMAC_KEY', 'err');
        } else if (res.replayStatus === 'replay_blocked') {
          this.notify(`REPLAY BLOCKED: Counter ${res.counter} <= last accepted ${res.previousCounter}`, 'err');
        } else {
          this.notify(`Verified NTAG 22x SUN Tap (UID ${res.uid}, Counter #${res.counter})`, 'ok');
        }
      } catch (e) {
        this.notify(e.message, 'err');
      }
    },

    resetNtag22xReplayState() {
      this.ntag22xReplayMap = {};
      if (this.ntag22xVerifyResult) {
        this.ntag22xVerifyResult = { ...this.ntag22xVerifyResult, replayStatus: 'untracked', previousCounter: null };
      }
      this.notify('Cleared local NTAG 22x SUN monotonic replay counter window', 'info');
    },

    _buildCurrentNtag22xSimTap(counterVal) {
      return generateNtag22xSunTap({
        urlTemplate: this.ntag22xForm.urlTemplate,
        chip: this.ntag22xForm.chip,
        uidHex: this.ntag22xSimForm.uidHex || '043302218D3D00',
        counter: counterVal,
        ttAscii: this.ntag22xSimForm.ttPreset || 'CC00000000',
        sunKeyHex: this.ntag22xForm.sunKeyHex,
        prependLockTlv: Boolean(this.ntag22xForm.prependLockTlv),
      });
    },

    stepNtag22xSimTap() {
      try {
        const curCtr = Math.max(0, Number(this.ntag22xSimForm.counter) || 0) & 0xFFFFFF;
        const tap = this._buildCurrentNtag22xSimTap(curCtr);
        this.ntag22xSimLastTap = tap;
        this.ntag22xSimForm.counter = (curCtr + 1) & 0xFFFFFF;
        if (this.ntag22xSimActive && emulator.running) {
          emulator.ndefBytes = tap.ndefBytes;
        }
        this.notify(`Simulated ${tap.chip} SUN Tap #${tap.counter}`);
      } catch (e) {
        this.notify(e.message, 'err');
      }
    },

    async toggleNtag22xTapSimulator() {
      if (this.ntag22xSimActive) {
        emulator.onTapComplete = null;
        this.ntag22xSimActive = false;
        await emulator.stop();
        this.notify('NTAG 22x SUN Tap Simulator stopped', 'info');
        return;
      }
      if (!this.connected) { this.notify('Connect a PN532 reader first (or use Step Tap +1 offline)', 'err'); return; }
      let initialTap;
      try {
        initialTap = this._buildCurrentNtag22xSimTap(Number(this.ntag22xSimForm.counter) || 1);
      } catch (e) {
        this.notify(e.message, 'err');
        return;
      }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.ntag22xSimLastTap = initialTap;
      this.ntag22xSimActive = true;
      emulator.onTapComplete = () => {
        const nextCtr = ((Number(this.ntag22xSimForm.counter) || 1) + 1) & 0xFFFFFF;
        this.ntag22xSimForm.counter = nextCtr;
        const nextTap = this._buildCurrentNtag22xSimTap(nextCtr);
        this.ntag22xSimLastTap = nextTap;
        return nextTap.ndefBytes;
      };
      try {
        const uid3 = initialTap.uidCompact.slice(-6);
        await emulator.start(initialTap.ndefBytes, { protocol: 'type4', uidHex: uid3, writable: false });
        this.notify(`NTAG 22x SUN Tap Simulator active (Counter #${initialTap.counter}) - tap phone to PN532!`);
      } catch (e) {
        emulator.onTapComplete = null;
        this.ntag22xSimActive = false;
        this.notify(e.message, 'err');
      }
    },

    async readNtag424RealUidAction() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.readNtag424CardUid({
          keyNo: 0,
          keyHex: this.ntag424Form.authKeyHex,
        });
        this.ntag424RealUidResult = res;
        if (res.uidCompact && res.uidCompact.length === 14) {
          this.ntag424SimForm.uidHex = res.uidCompact;
        }
        this.notify(`Decoded Real 7B Card UID via 0x51: ${res.uid}`);
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },

    async readNtag424TtAction() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const tt = await tags.readNtag424TtStatus({
          keyNo: 0,
          keyHex: this.ntag424Form.authKeyHex,
          useAuth: false,
        });
        this.ntag424TtResult = tt;
        if (tt.permChar && tt.currChar) {
          this.ntag424SimForm.ttStatus = `${tt.permChar}${tt.currChar}`;
        }
        if (this.lastTag && this.lastTag.desfire) {
          this.lastTag.desfire.ttStatus = tt;
          this.lastTag.tamper_status = tt;
          this._structuredCacheKey = '';
        }
        this.notify(`TagTamper (0xF7): ${tt.summary}`);
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },

    openTagInNtag424Lab() {
      if (!this.lastTag) return;
      if (this.lastTag.uid_compact && this.lastTag.uid_compact.length === 14) {
        this.ntag424SimForm.uidHex = this.lastTag.uid_compact;
      }
      const sunHits = this.lastTag.desfire && Array.isArray(this.lastTag.desfire.sun) ? this.lastTag.desfire.sun : [];
      if (sunHits.length && sunHits[0].url) {
        this.ntag424VerifyUrl = sunHits[0].url;
      } else {
        const uriRec = (this.lastTag.records || []).find((r) => r.full_uri || r.uri);
        if (uriRec) this.ntag424VerifyUrl = uriRec.full_uri || uriRec.uri;
      }
      const fs = this.lastTag.desfire?.ntag424?.ndefFileSettings;
      if (fs && fs.sdmEnabled && fs.sdm) {
        this.ntag424Form.accessHex = fs.accessCompact || this.ntag424Form.accessHex;
        this.ntag424Form.sdmMetaReadKeyNo = fs.sdm.sdmMetaReadKeyNo;
        this.ntag424Form.sdmFileReadKeyNo = fs.sdm.sdmFileReadKeyNo === 0x0F ? 0 : fs.sdm.sdmFileReadKeyNo;
      }
      this.tab = 'clone';
      this.cloneCardsOpen.clone_ntag424 = true;
      if (this.ntag424VerifyUrl) {
        try { this.verifyNtag424UrlAction(); } catch {}
      }
      this.notify('Opened NTAG 424 DNA tag in Clone & Tools #13', 'info');
    },

    generateNtag424TestUrl() {
      try {
        const tap = generateNtag424SunTap({
          urlTemplate: this.ntag424Form.urlTemplate,
          uidHex: this.ntag424SimForm.uidHex || '04112233445566',
          counter: this.ntag424TestCounter,
          sdmEncKeyHex: this.ntag424Form.sdmEncKeyHex,
          sdmMacKeyHex: this.ntag424Form.sdmMacKeyHex,
          sdmMetaReadKeyNo: Number(this.ntag424Form.sdmMetaReadKeyNo),
          sdmFileReadKeyNo: Number(this.ntag424Form.sdmFileReadKeyNo),
          accessHex: this.ntag424Form.accessHex,
          macInputScope: this.ntag424Form.macInputScope,
          ttStatusAscii: this.ntag424SimForm.ttStatus || 'CC',
        });
        this.ntag424TestTap = tap;
        this.ntag424TestCounter = (tap.counter + 1) & 0xFFFFFF;
        this.notify(`Generated SUN test URL (Counter #${tap.counter})`);
      } catch (e) {
        this.notify(e.message, 'err');
      }
    },

    pipeTestUrlToVerifier() {
      if (!this.ntag424TestTap) return;
      this.ntag424VerifyUrl = this.ntag424TestTap.url;
      this.verifyNtag424UrlAction();
    },

    verifyNtag424UrlAction() {
      try {
        this.sunForm.sdmEncKeyHex = this.ntag424Form.sdmEncKeyHex;
        this.sunForm.sdmMacKeyHex = this.ntag424Form.sdmMacKeyHex;
        const res = verifyNtag424SunUrl(this.ntag424VerifyUrl, {
          sdmEncKeyHex: this.ntag424Form.sdmEncKeyHex,
          sdmMacKeyHex: this.ntag424Form.sdmMacKeyHex,
          macInputScope: 'auto',
          replayState: this.ntag424ReplayMap,
          updateReplayState: true,
        });
        this.sunResult = res;
        if (res.cmacVerified === false) {
          this.notify('SUN CMAC INVALID - key or MAC input mismatch', 'err');
        } else if (res.replayStatus === 'replay_blocked') {
          this.notify(`REPLAY BLOCKED: Counter ${res.counter} <= last accepted ${res.previousCounter}`, 'err');
        } else {
          this.notify(`Verified SUN Tap (UID ${res.uid}, Counter #${res.counter})`, 'ok');
        }
      } catch (e) {
        this.notify(e.message, 'err');
      }
    },

    resetNtag424ReplayState() {
      this.ntag424ReplayMap = {};
      if (this.sunResult) {
        this.sunResult = { ...this.sunResult, replayStatus: 'untracked', previousCounter: null };
      }
      this.notify('Cleared local SUN monotonic replay counter window', 'info');
    },

    async provisionNtag424Action() {
      const c = this.ntag424ComputedTemplate();
      if (!c.ok) { this.notify(c.error, 'err'); return; }
      const b = c.built;
      const warn = `Provision NTAG 424 DNA File 02 (SUN / Anti-Cloning)?\n\nTemplate: ${b.urlTemplate}\nFile 02 Size: ${b.fileSize}B  |  AccessRights: ${b.accessHex}\nMetaRead: ${b.isPlainMeta ? 'Plain UID/Ctr (0xE)' : ('Encrypted Key #' + b.sdmMetaReadKeyNo)}  |  FileRead MAC: ${b.hasCmac ? ('Key #' + b.sdmFileReadKeyNo) : 'Off'}\n\nEnsure App Key #0 matches the tag on the reader. Continue?`;
      if (!window.confirm(warn)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.provisionNtag424SunTag({
          urlTemplate: this.ntag424Form.urlTemplate,
          authKeyNo: 0,
          authKeyHex: this.ntag424Form.authKeyHex,
          accessHex: this.ntag424Form.accessHex,
          sdmMetaReadKeyNo: Number(this.ntag424Form.sdmMetaReadKeyNo),
          sdmFileReadKeyNo: Number(this.ntag424Form.sdmFileReadKeyNo),
          macInputScope: this.ntag424Form.macInputScope,
        });
        this.notify(`Provisioned NTAG 424 DNA (${res.uid}) - File 02 SDM armed (${b.fileSize}B)`);
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },

    async disableNtag424SdmAction() {
      if (!window.confirm('Disable SDM / SUN dynamic mirroring on NTAG 424 DNA File 02 and restore Open Read/Write NDEF access (E0EE)?')) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.disableNtag424SdmTag({
          authKeyNo: 0,
          authKeyHex: this.ntag424Form.authKeyHex,
          accessHex: 'E0EE',
        });
        this.notify(`Disabled SDM on NTAG 424 DNA (${res.uid})`);
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },

    randomizeNtag424NewKey() {
      const b = new Uint8Array(16);
      crypto.getRandomValues(b);
      this.ntag424KeyRot.newKeyHex = fmtHex(b).replace(/\s+/g, '');
    },

    async rotateNtag424KeyAction() {
      const kn = Number(this.ntag424KeyRot.keyNo) || 0;
      const newClean = String(this.ntag424KeyRot.newKeyHex || '').replace(/\s+/g, '').toUpperCase();
      if (!/^[0-9A-F]{32}$/.test(newClean)) {
        this.notify('New AES-128 key must be 16 bytes (32 hex characters)', 'err');
        return;
      }
      const warn = `CRITICAL KEY ROTATION: Change NTAG 424 DNA Key #${kn} via EV2 ChangeKey (0xC4)?\n\nNew Key #${kn}: ${newClean}\n\nField532 will download a local JSON key backup receipt BEFORE sending ChangeKey. Losing Key #0 permanently locks out tag configuration. Continue?`;
      if (!window.confirm(warn)) return;

      const receipt = {
        schema: 'field532-ntag424-key-backup-v1',
        created_utc: new Date().toISOString(),
        target_uid: this.lastTag?.uid || 'pending-tap',
        rotated_key_no: kn,
        key_version: Number(this.ntag424KeyRot.keyVersion) || 1,
        old_key_hex: String(kn === 0 ? this.ntag424Form.authKeyHex : this.ntag424KeyRot.oldKeyHex).replace(/\s+/g, '').toUpperCase(),
        new_key_hex: newClean,
      };
      this.downloadBlob(JSON.stringify(receipt, null, 2), `ntag424-key${kn}-backup-${Date.now()}.json`, 'application/json');

      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.rotateNtag424Key({
          keyNo: kn,
          oldKeyHex: kn === 0 ? this.ntag424Form.authKeyHex : this.ntag424KeyRot.oldKeyHex,
          newKeyHex: newClean,
          keyVersion: Number(this.ntag424KeyRot.keyVersion) || 1,
          authKeyZeroHex: this.ntag424Form.authKeyHex,
        });
        if (kn === 0) this.ntag424Form.authKeyHex = newClean;
        if (kn === Number(this.ntag424Form.sdmMetaReadKeyNo)) this.ntag424Form.sdmEncKeyHex = newClean;
        if (kn === Number(this.ntag424Form.sdmFileReadKeyNo)) this.ntag424Form.sdmMacKeyHex = newClean;
        this.ntag424KeyRot.oldKeyHex = newClean;
        this.notify(`Rotated NTAG 424 DNA Key #${kn} on ${res.uid} (backup JSON downloaded)`);
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },

    _buildCurrentSimTap(counterVal) {
      return generateNtag424SunTap({
        urlTemplate: this.ntag424Form.urlTemplate,
        uidHex: this.ntag424SimForm.uidHex || '04112233445566',
        counter: counterVal,
        sdmEncKeyHex: this.ntag424Form.sdmEncKeyHex,
        sdmMacKeyHex: this.ntag424Form.sdmMacKeyHex,
        sdmMetaReadKeyNo: Number(this.ntag424Form.sdmMetaReadKeyNo),
        sdmFileReadKeyNo: Number(this.ntag424Form.sdmFileReadKeyNo),
        accessHex: this.ntag424Form.accessHex,
        macInputScope: this.ntag424Form.macInputScope,
        ttStatusAscii: this.ntag424SimForm.ttStatus || 'CC',
      });
    },

    stepNtag424SimTap() {
      try {
        const curCtr = Math.max(0, Number(this.ntag424SimForm.counter) || 0) & 0xFFFFFF;
        const tap = this._buildCurrentSimTap(curCtr);
        this.ntag424SimLastTap = tap;
        this.ntag424SimForm.counter = (curCtr + 1) & 0xFFFFFF;
        if (this.ntag424SimActive && emulator.running) {
          emulator.ndefBytes = tap.ndefBytes;
        }
        this.notify(`Simulated SUN Tap #${tap.counter}`);
      } catch (e) {
        this.notify(e.message, 'err');
      }
    },

    async toggleNtag424TapSimulator() {
      if (this.ntag424SimActive) {
        emulator.onTapComplete = null;
        this.ntag424SimActive = false;
        await emulator.stop();
        this.notify('NTAG 424 DNA SUN Tap Simulator stopped', 'info');
        return;
      }
      if (!this.connected) { this.notify('Connect a PN532 reader first (or use Step Tap +1 offline)', 'err'); return; }
      let initialTap;
      try {
        initialTap = this._buildCurrentSimTap(Number(this.ntag424SimForm.counter) || 1);
      } catch (e) {
        this.notify(e.message, 'err');
        return;
      }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.ntag424SimLastTap = initialTap;
      this.ntag424SimActive = true;
      emulator.onTapComplete = () => {
        const nextCtr = ((Number(this.ntag424SimForm.counter) || 1) + 1) & 0xFFFFFF;
        this.ntag424SimForm.counter = nextCtr;
        const nextTap = this._buildCurrentSimTap(nextCtr);
        this.ntag424SimLastTap = nextTap;
        return nextTap.ndefBytes;
      };
      try {
        const uid3 = initialTap.uidCompact.slice(-6);
        await emulator.start(initialTap.ndefBytes, { protocol: 'type4', uidHex: uid3, writable: false });
        this.notify(`SUN Tap Simulator active (Counter #${initialTap.counter}) - tap phone to PN532!`);
      } catch (e) {
        emulator.onTapComplete = null;
        this.ntag424SimActive = false;
        this.notify(e.message, 'err');
      }
    },

    sdmPreviewHex() {
      try { return buildNtag424SdmSettings(this.sdmCfgForm).payloadHex; }
      catch (e) { return `Invalid: ${e.message}`; }
    },
    async applyNtag424Sdm() {
      if (!window.confirm('WARNING: Configure NTAG 424 DNA File 02 SDM/SUN settings (ChangeFileSettings 0x5F) using EV2 Auth? Ensure offsets match your NDEF URL placeholder. Continue?')) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await tags.desfireRunAuthAndFile({ ...this.dfForm, keyHex: this.ntag424Form.authKeyHex || this.dfForm.keyHex, op: 'configure_sdm', sdmOpts: this.sdmCfgForm });
        this.dfResult = `SDM Configured (0x5F): ${r.payloadHex}`;
        this.notify('NTAG 424 DNA SDM FileSettings updated');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    deriveBacKeysOffline() {
      try {
        this.bacDerived = deriveBacKeysFromMrz(this.bacForm);
        this.notify(`Derived ICAO 9303 BAC K_enc/K_mac offline (MRZ check digits valid)`);
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async runBacAuthOffline() {
      if (!this.connected) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      this.bacAuthResult = null;
      try {
        const targets = await tags.pollForTarget(5000, { multiProtocol: true, maxTg: 1 });
        if (!targets.length) throw new Error('No ePassport / eMRTD detected on reader');
        this.bacAuthResult = await authenticateEPassportBac(driver, targets[0].tg, this.bacForm);
        this.notify('ePassport BAC mutual authentication succeeded (session keys established)');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    // --- Multi-Step Protocol Sequencer & NDEF Boundary Vector Generator ---
    async runSequencer() {
      if (!this.connected || this.seqRunning) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.seqRunning = true;
      this.seqAbort = false;
      this.seqResult = { total: 0, passed: 0, failed: 0, allPassed: false, elapsedMs: 0, results: [] };
      try {
        this.seqResult = await runProtocolSequence(driver, this.seqScript, {
          shouldStop: () => this.seqAbort,
          onStep: (_rec, all) => { this.seqResult = { ...this.seqResult, results: [...all] }; },
        });
        this.notify(`Sequencer: ${this.seqResult.passed}/${this.seqResult.total} step(s) passed`, this.seqResult.allPassed ? 'ok' : 'err');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.seqRunning = false; this.seqAbort = false; }
    },
    stopSequencer() { this.seqAbort = true; },
    saveSequencerScript() {
      this.downloadBlob(JSON.stringify({ format: 'field532-sequence-v1', script: this.seqScript }, null, 2), 'field532-sequence.json', 'application/json');
    },
    loadSequencerScript(ev) {
      const f = ev.target.files[0];
      if (!f) return;
      const rd = new FileReader();
      rd.onload = () => {
        try {
          const txt = String(rd.result || '');
          if (txt.trim().startsWith('{')) {
            const obj = JSON.parse(txt);
            if (obj.script) this.seqScript = obj.script;
          } else {
            this.seqScript = txt;
          }
          this.notify(`Loaded protocol sequence from ${f.name}`, 'info');
        } catch (e) { this.notify(e.message, 'err'); }
      };
      rd.readAsText(f);
      ev.target.value = '';
    },
    previewBoundaryVector() {
      try {
        this.boundaryPreview = buildNdefBoundaryVector(this.selectedBoundaryVec);
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async emulateBoundaryVector() {
      if (!this.connected) return;
      try {
        const v = buildNdefBoundaryVector(this.selectedBoundaryVec);
        this.boundaryPreview = v;
        this.emuProtocol = 'type4';
        this.emuSource = 'custom_hex';
        this.emuCustomHex = v.ndefHex;
        this.tab = 'emulate';
        await this.startEmulation();
        this.notify(`Emulating NDEF boundary vector "${v.id}" (${v.ndefLen}B)`, 'info');
      } catch (e) { this.notify(e.message, 'err'); }
    },
    downloadBoundaryVector() {
      try {
        const v = buildNdefBoundaryVector(this.selectedBoundaryVec);
        this.boundaryPreview = v;
        this.downloadBlob(v.ndefBytes, `field532-boundary-${v.id}.ndef`, 'application/octet-stream');
      } catch (e) { this.notify(e.message, 'err'); }
    },

    // --- Relay Timing Profiler, 2D RF Shmoo Plotter & Perimeter Anomaly Logger ---
    async runTimingProfile() {
      if (!this.connected || this.timingRunning) return;
      await this._stopEmuIfRunning();
      this.autoRead = false;
      this.timingRunning = true;
      this.timingAbort = false;
      this.timingResult = null;
      this.timingProgress = { done: 0, total: this.timingSamples, ok: 0, failures: 0 };
      try {
        this.timingResult = await runTimingProfiler(driver, {
          samples: this.timingSamples,
          probeMode: this.timingProbeMode,
          shouldStop: () => this.timingAbort,
          onProgress: (p) => { this.timingProgress = p; },
        });
        this.notify(this.timingResult.stats.verdict, this.timingResult.stats.risk === 'high' ? 'err' : 'ok');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.timingRunning = false; this.timingAbort = false; }
    },
    stopTimingProfile() { this.timingAbort = true; },
    exportTimingJson() {
      if (this.timingResult) this.downloadBlob(JSON.stringify(this.timingResult, null, 2), 'field532-timing-profile.json', 'application/json');
    },
    async runShmooPlot() {
      if (!this.connected || this.shmooRunning) return;
      await this._stopEmuIfRunning();
      this.autoRead = false;
      this.shmooRunning = true;
      this.shmooAbort = false;
      this.shmooResult = null;
      this.shmooProgress = { completed: 0, totalCells: 48, pct: 0, cw: 0, db: 0, ok: false };
      try {
        this.shmooResult = await runRfShmooPlot(driver, {
          shouldStop: () => this.shmooAbort,
          onProgress: (p) => { this.shmooProgress = p; },
        });
        this.notify(`2D RF Shmoo complete: ${this.shmooResult.marginPct}% operating margin`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.shmooRunning = false; this.shmooAbort = false; }
    },
    stopShmooPlot() { this.shmooAbort = true; },
    exportShmooJson() {
      if (this.shmooResult) this.downloadBlob(JSON.stringify(this.shmooResult, null, 2), 'field532-rf-shmoo.json', 'application/json');
    },
    async togglePerimeterLogger() {
      if (this.perimRunning) {
        this.perimRunning = false;
        return;
      }
      if (!this.connected) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.perimRunning = true;
      let prevExt = false;
      let prevUid = '';
      try {
        if (!this.perimPollCard) await driver.setRfField(false).catch(() => {});
        this.perimEvents.unshift({ utc: new Date().toISOString(), type: 'MONITOR_START', externalField: false, status1Hex: '-', cardUid: '', detail: `Mode: ${this.perimPollCard ? 'External RF + Card Poll' : 'Passive External RF Only'}` });
        while (this.perimRunning && this.connected) {
          try {
            const s = await samplePerimeterStatus(driver, { pollCard: this.perimPollCard });
            if (s.externalField !== prevExt) {
              this.perimEvents.unshift({
                utc: s.utc,
                type: s.externalField ? 'EXTERNAL_RF_DETECTED' : 'EXTERNAL_RF_CLEARED',
                externalField: s.externalField,
                status1Hex: s.status1Hex,
                cardUid: s.cardUid,
                detail: s.externalField ? 'External 13.56 MHz carrier appeared near antenna' : 'External 13.56 MHz carrier turned off',
              });
              prevExt = s.externalField;
            }
            if (s.cardUid && s.cardUid !== prevUid) {
              this.perimEvents.unshift({
                utc: s.utc,
                type: 'UNEXPECTED_CARD_PRESENT',
                externalField: s.externalField,
                status1Hex: s.status1Hex,
                cardUid: s.cardUid,
                detail: `Card detected on coil: ${s.cardUid}`,
              });
              prevUid = s.cardUid;
            } else if (!s.cardUid) {
              prevUid = '';
            }
            if (this.perimEvents.length > 500) this.perimEvents.length = 500;
          } catch {}
          await sleep(300);
        }
      } finally {
        this.perimRunning = false;
        await driver.setRfField(true).catch(() => {});
        this.rfFieldOn = driver.rfFieldOn;
      }
    },
    exportPerimeter(fmt) {
      if (!this.perimEvents.length) return;
      const body = exportPerimeterEvents(this.perimEvents, fmt);
      this.downloadBlob(body, `field532-rf-perimeter.${fmt}`, fmt === 'jsonl' ? 'application/x-ndjson' : 'text/csv');
    },
    exportTagJson() {
      if (this.lastTag) this.downloadBlob(exportTagJson(this.lastTag), `tag-${this.lastTag.uid_compact || 'dump'}.json`, 'application/json');
    },
    exportFlipper() {
      if (this.lastTag) this.downloadBlob(exportFlipperNfc(this.lastTag), `tag-${this.lastTag.uid_compact || 'dump'}.nfc`, 'text/plain');
    },
    exportPicopassFile() {
      if (!this.lastTag || this.lastTag.family !== 'picopass') return;
      this.downloadBlob(exportPicopass(this.lastTag), `tag-${this.lastTag.uid_compact || 'picopass'}.picopass`, 'text/plain');
    },
    exportTagBinary() {
      if (!this.lastTag) return;
      const bytes = exportRawBinary(this.lastTag);
      if (!bytes.length) { this.notify('No binary memory or NDEF payload available to export', 'err'); return; }
      const ext = this.lastTag.family === 'rf_trace'
        ? 'trace'
        : ((this.lastTag.sectors && this.lastTag.sectors.length)
          ? 'mfd'
          : ((this.lastTag.pages && this.lastTag.pages.length)
            || this.lastTag.family === 'p2p_snep'
            || this.lastTag.family === 'sr176'
            || this.lastTag.family === 'type5'
            || Boolean(this.lastTag.raw_trailing_hex)
            ? 'bin'
            : 'ndef'));
      this.downloadBlob(bytes, `tag-${this.lastTag.uid_compact || 'dump'}.${ext}`, 'application/octet-stream');
    },
    exportRawNdef() {
      const bytes = encodeRecords(this.writeRecords);
      this.downloadBlob(bytes, 'layout.ndef', 'application/octet-stream');
    },
    importTagFile(ev) {
      const f = ev.target.files[0];
      if (!f) return;
      const name = f.name.toLowerCase();
      const rd = new FileReader();
      const finish = (tag, { preserveDecrypted = false } = {}) => {
        // Pause Auto-Scan so a virtual Simulator tag or tag resting on the coil
        // does not immediately overwrite the imported dump 120ms later!
        this._activateReadTag(tag, { pauseAutoRead: true, preserveDecrypted });
        const propNote = tag.filament_tag ? ` · ${tag.filament_tag.format_label}` : (tag.proprietary_tag ? ` · ${tag.proprietary_tag.platform}` : '');
        const decNote = tag.decrypted_data && tag.decrypted_data.verified === true ? ' · Decrypted' : '';
        this.notify(`Imported ${f.name} (${tag.chip}${propNote}${decNote}, ${tag.records.length} record(s))`);
      };
      if (name.endsWith('.bin') || name.endsWith('.mfd') || name.endsWith('.mfc') || name.endsWith('.dmp') || name.endsWith('.dump') || name.endsWith('.ndef')) {
        rd.onload = () => {
          try {
            const rawBytes = new Uint8Array(rd.result);
            if (detectAmiiboKeyFile(rawBytes)) {
              const entry = keyVault.importKeyFile(rawBytes, f.name);
              this.keyVaultEntries = keyVault.listEntries();
              this.showKeyVaultPanel = true;
              if (this.lastTag) {
                this._applyKeyVaultToTag(this.lastTag, { autoReveal: false });
                this._initDefaultInspector(this.lastTag);
              }
              this.notify(entry.complete
                ? `Loaded key file ${f.name} into Decryption Keys (auto-applied to matching tags)`
                : (entry.warnings[0] || `Loaded partial key file ${f.name} into Decryption Keys`), entry.complete ? 'ok' : 'info');
              return;
            }
            if (detectMultiTagBundle(rawBytes)) {
              const summary = summarizeMultiTagBundle(rawBytes, f.name);
              activeBundleBytes = rawBytes;
              this.importedBundle = { ...summary, activeSlot: 0 };
              this.bundleSearch = '';
              const firstTag = importBundleSlot(rawBytes, 0, f.name);
              this._activateReadTag(firstTag, { pauseAutoRead: true, keepBundle: true });
              const decNote = firstTag.decrypted_data && firstTag.decrypted_data.verified === true ? ' · Decrypted' : '';
              this.notify(`Loaded multi-tag bundle ${f.name} (${summary.slotCount} x ${summary.slotSize}B slots) - viewing slot 1/${summary.slotCount}${decNote}`);
              return;
            }
            finish(importRawBinary(rawBytes, f.name));
          }
          catch (e) { this.notify(e.message, 'err'); }
        };
        rd.readAsArrayBuffer(f);
      } else if (name.endsWith('.json') || name.endsWith('.pm3json') || name.endsWith('.mdjson')) {
        rd.onload = () => {
          try { finish(importTagJson(rd.result), { preserveDecrypted: true }); }
          catch (e) { this.notify(e.message, 'err'); }
        };
        rd.readAsText(f);
      } else if (name.endsWith('.picopass')) {
        rd.onload = () => {
          try { finish(importPicopass(rd.result)); }
          catch (e) { this.notify(e.message, 'err'); }
        };
        rd.readAsText(f);
      } else if (name.endsWith('.mct') || name.endsWith('.eml')) {
        rd.onload = () => {
          try { finish(importMctOrEml(rd.result, f.name)); }
          catch (e) { this.notify(e.message, 'err'); }
        };
        rd.readAsText(f);
      } else if (name.endsWith('.trace')) {
        rd.onload = () => {
          try {
            const traceTag = importProxmarkTrace(new Uint8Array(rd.result), f.name);
            this._activateReadTag(traceTag, { pauseAutoRead: true });
            this.notify(`Imported RF trace ${f.name} (${traceTag.rf_trace.packetCount} frames · ${traceTag.rf_trace.detectedProtocol} · ${traceTag.rf_trace.inferredTarget})`);
          } catch (e) { this.notify(e.message, 'err'); }
        };
        rd.readAsArrayBuffer(f);
      } else if (name.endsWith('.dfc')) {
        rd.onload = () => {
          try { finish(importDesfireDfc(rd.result, f.name)); }
          catch (e) { this.notify(e.message, 'err'); }
        };
        rd.readAsText(f);
      } else {
        rd.onload = () => {
          try {
            const txt = String(rd.result || '');
            const trimmed = txt.trim();
            if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
              finish(importTagJson(txt), { preserveDecrypted: true });
            } else if (/^Filetype:\s*DFC Credential/im.test(trimmed)) {
              finish(importDesfireDfc(txt, f.name));
            } else {
              try {
                finish(importFlipperNfc(txt));
              } catch (flpErr) {
                if (/Unsupported Flipper file type/i.test(flpErr.message)) {
                  const aux = parseFlipperAuxiliaryResource(txt);
                  const detail = aux.kind === 'flipper_nfc_test'
                    ? `${aux.timingsLength} RF pulse timings, plain=${aux.plainDataHex || 'none'}`
                    : `${aux.count} lookup entries`;
                  this.notify(`Parsed Flipper auxiliary resource ${f.name} (${aux.filetype}: ${detail} — non-tag resource file)`, 'info');
                  return;
                }
                throw flpErr;
              }
            }
          } catch (e) { this.notify(e.message, 'err'); }
        };
        rd.readAsText(f);
      }
      ev.target.value = '';
    },
    filteredBundleSlots() {
      if (!this.importedBundle || !Array.isArray(this.importedBundle.slots)) return [];
      const q = (this.bundleSearch || '').trim().toLowerCase();
      if (!q) return this.importedBundle.slots;
      return this.importedBundle.slots.filter((s) =>
        s.label.toLowerCase().includes(q)
        || (s.amiibo_id && s.amiibo_id.toLowerCase().includes(q))
      );
    },
    selectBundleSlot(slotIdx) {
      if (!this.importedBundle || !activeBundleBytes) return;
      const idx = Number(slotIdx);
      if (!Number.isInteger(idx) || idx < 0 || idx >= this.importedBundle.slotCount) return;
      try {
        const tag = importBundleSlot(activeBundleBytes, idx, this.importedBundle.filename);
        this.importedBundle.activeSlot = idx;
        this._activateReadTag(tag, { pauseAutoRead: true, keepBundle: true });
      } catch (e) {
        this.notify(e.message, 'err');
      }
    },
    stepBundleSlot(delta) {
      if (!this.importedBundle || !activeBundleBytes) return;
      const list = this.filteredBundleSlots();
      if (!list.length) return;
      const curPos = list.findIndex((s) => s.index === this.importedBundle.activeSlot);
      const nextPos = curPos === -1
        ? (delta >= 0 ? 0 : list.length - 1)
        : (curPos + delta + list.length) % list.length;
      this.selectBundleSlot(list[nextPos].index);
    },
    exportCurrentBundleSlot() {
      if (!this.importedBundle || !activeBundleBytes) return;
      const idx = this.importedBundle.activeSlot;
      const off = idx * this.importedBundle.slotSize;
      const slice = activeBundleBytes.slice(off, off + this.importedBundle.slotSize);
      const base = (this.importedBundle.filename || 'bundle').replace(/\.[^.]+$/, '');
      const uidPart = (this.lastTag && this.lastTag.uid_compact) ? `-${this.lastTag.uid_compact}` : '';
      const outName = `${base}-slot-${String(idx + 1).padStart(3, '0')}${uidPart}.bin`;
      this.downloadBlob(slice, outName, 'application/octet-stream');
      this.notify(`Exported slot ${idx + 1}/${this.importedBundle.slotCount} (${slice.length}B) as ${outName}`);
    },
    _applyKeyVaultToTag(tag, { autoReveal = true, preserveExisting = false } = {}) {
      if (!tag) {
        if (autoReveal) this.showKeyVaultPanel = false;
        return null;
      }
      const savedDec = (preserveExisting && tag.decrypted_data) ? tag.decrypted_data : null;
      let res = keyVault.applyToTag(tag);
      if (!res && savedDec && keyVault.listEntries().filter((e) => e.complete).length === 0) {
        tag.decrypted_data = savedDec;
        res = savedDec;
      }
      if (autoReveal) {
        this.showKeyVaultPanel = Boolean(res);
      }
      return res;
    },
    async importKeyVaultFiles(ev) {
      const files = Array.from(ev.target.files || []);
      if (!files.length) return;
      let loadedCount = 0;
      let lastEntry = null;
      for (const f of files) {
        try {
          const buf = await f.arrayBuffer();
          lastEntry = keyVault.importKeyFile(new Uint8Array(buf), f.name);
          loadedCount++;
        } catch (e) {
          this.notify(e.message, 'err');
        }
      }
      ev.target.value = '';
      this.keyVaultEntries = keyVault.listEntries();
      if (loadedCount > 0) {
        if (this.lastTag) {
          this._applyKeyVaultToTag(this.lastTag, { autoReveal: false });
          this._initDefaultInspector(this.lastTag);
        }
        if (lastEntry && !lastEntry.complete && lastEntry.warnings.length) {
          this.notify(lastEntry.warnings[0], 'info');
        } else {
          const decMsg = this.lastTag && this.lastTag.decrypted_data && this.lastTag.decrypted_data.verified === true
            ? ' and decrypted current tag'
            : '';
          this.notify(`Saved ${loadedCount} key file(s) to Decryption Keys${decMsg}`);
        }
      }
    },
    removeKeyVaultEntry(id) {
      if (keyVault.removeEntry(id)) {
        this.keyVaultEntries = keyVault.listEntries();
        this.showDecryptedPages = false;
        this.memViewPlaintext = false;
        if (this.lastTag) {
          this._applyKeyVaultToTag(this.lastTag, { autoReveal: false });
          this._initDefaultInspector(this.lastTag);
        }
        this.notify('Removed key from Decryption Keys', 'info');
      }
    },
    clearKeyVault() {
      keyVault.clear();
      this.keyVaultEntries = [];
      this.showDecryptedPages = false;
      this.memViewPlaintext = false;
      if (this.lastTag) {
        this._applyKeyVaultToTag(this.lastTag, { autoReveal: false });
        this._initDefaultInspector(this.lastTag);
      }
      this.notify('Cleared all keys from Decryption Keys', 'info');
    },
    downloadDecryptedBinary() {
      if (!this.lastTag || !this.lastTag.decrypted_data || !this.lastTag.decrypted_data.plain_ntag_hex) return;
      const bytes = parseHex(this.lastTag.decrypted_data.plain_ntag_hex);
      this.downloadBlob(bytes, `tag-${this.lastTag.uid_compact || 'amiibo'}-decrypted.bin`, 'application/octet-stream');
    },
    applyFilamentPreset(presetId) {
      const p = FILAMENT_PRESETS.find((x) => x.id === presetId);
      if (!p) return;
      this.filamentForm.preset = p.id;
      this.filamentForm.material = p.material;
      this.filamentForm.detailed_material = p.detailed;
      this.filamentForm.modifier = p.modifier;
      this.filamentForm.min_temp_c = p.min_temp_c;
      this.filamentForm.max_temp_c = p.max_temp_c;
      this.filamentForm.target_temp_c = p.target_temp_c;
      this.filamentForm.bed_temp_c = p.bed_temp_c;
      this.filamentForm.bed_min_temp_c = p.bed_min_temp_c;
      this.filamentForm.bed_max_temp_c = p.bed_max_temp_c;
      this.filamentForm.drying_temp_c = p.drying_temp_c;
      this.filamentForm.drying_time_h = p.drying_time_h;
      this.filamentForm.diameter_mm = p.diameter_mm;
      this.filamentForm.nozzle_diameter_mm = p.nozzle_diameter_mm;
      this.filamentForm.spool_weight_g = p.spool_weight_g;
      this.filamentForm.filament_length_m = p.filament_length_m;
      this.filamentForm.density_g_cm3 = p.density_g_cm3;
      this.filamentForm.creality_code = p.creality_code;
      this.filamentForm.material_id = p.bambu_material_id;
      this.filamentForm.variant_id = p.bambu_variant_id;
    },
    loadFilamentFromReadTab() {
      const ft = this.lastTag && this.lastTag.filament_tag;
      if (!ft) return;
      const writableFormat = ft.format === 'openprinttag' ? 'opentag3d' : ft.format;
      this.filamentForm.format = writableFormat;
      this.filamentForm.brand = ft.brand || 'Generic';
      this.filamentForm.material = ft.material || 'PLA';
      this.filamentForm.detailed_material = ft.detailed_material || ft.material || 'PLA';
      this.filamentForm.color_hex = normalizeHexColor(ft.color_hex, '#FFFFFF');
      this.filamentForm.secondary_color_hex = ft.secondary_color_hex ? normalizeHexColor(ft.secondary_color_hex, '') : '';
      this.filamentForm.color_name = ft.color_name || '';
      if (ft.min_temp_c) this.filamentForm.min_temp_c = ft.min_temp_c;
      if (ft.max_temp_c) this.filamentForm.max_temp_c = ft.max_temp_c;
      if (ft.bed_temp_c) this.filamentForm.bed_temp_c = ft.bed_temp_c;
      if (ft.bed_min_temp_c) this.filamentForm.bed_min_temp_c = ft.bed_min_temp_c;
      if (ft.bed_max_temp_c) this.filamentForm.bed_max_temp_c = ft.bed_max_temp_c;
      if (ft.drying_temp_c) this.filamentForm.drying_temp_c = ft.drying_temp_c;
      if (ft.drying_time_h) this.filamentForm.drying_time_h = ft.drying_time_h;
      if (ft.diameter_mm) this.filamentForm.diameter_mm = ft.diameter_mm;
      if (ft.nozzle_diameter_mm) this.filamentForm.nozzle_diameter_mm = ft.nozzle_diameter_mm;
      if (ft.spool_weight_g) this.filamentForm.spool_weight_g = ft.spool_weight_g;
      if (ft.filament_length_m) this.filamentForm.filament_length_m = ft.filament_length_m;
      if (ft.spool_width_mm) this.filamentForm.spool_width_mm = ft.spool_width_mm;
      if (ft.density_g_cm3) this.filamentForm.density_g_cm3 = ft.density_g_cm3;
      if (ft.material_id) this.filamentForm.material_id = ft.material_id;
      if (ft.variant_id) this.filamentForm.variant_id = ft.variant_id;
      if (ft.sku) this.filamentForm.sku = ft.sku;
      if (ft.serial) this.filamentForm.serial = ft.serial;
      if (ft.format === 'creality_cfs' && ft.material_id) this.filamentForm.creality_code = ft.material_id;
      if (ft.format === 'openspool' || ft.format === 'opentag3d' || ft.format === 'openprinttag') {
        this.tab = 'write';
        this.editIdx = -1;
        this.draft = {
          kind: 'filament',
          format: ft.format === 'openprinttag' ? 'opentag3d' : ft.format,
          preset: 'pla_basic',
          brand: this.filamentForm.brand,
          material: this.filamentForm.material,
          detailed_material: this.filamentForm.detailed_material,
          modifier: this.filamentForm.modifier || '',
          color_hex: this.filamentForm.color_hex,
          color_name: this.filamentForm.color_name,
          min_temp_c: this.filamentForm.min_temp_c,
          max_temp_c: this.filamentForm.max_temp_c,
          target_temp_c: this.filamentForm.target_temp_c || Math.round((this.filamentForm.min_temp_c + this.filamentForm.max_temp_c) / 2),
          bed_temp_c: this.filamentForm.bed_temp_c,
          drying_temp_c: this.filamentForm.drying_temp_c,
          drying_time_h: this.filamentForm.drying_time_h,
          diameter_mm: this.filamentForm.diameter_mm,
          nozzle_diameter_mm: this.filamentForm.nozzle_diameter_mm,
          spool_weight_g: this.filamentForm.spool_weight_g,
          filament_length_m: this.filamentForm.filament_length_m,
          density_g_cm3: this.filamentForm.density_g_cm3 || 1.24,
          sku: this.filamentForm.sku,
          serial: this.filamentForm.serial,
          id: '',
        };
        this.draftShowId = false;
        this.modalOpen = true;
        this.notify(`Loaded ${ft.format_label} filament spec into Write NDEF editor`);
      } else {
        this.openFilamentCloneLab(writableFormat);
        this.notify(`Loaded ${ft.format_label} filament spec into Clone & Tools (#4 Filament Spool Writer)`);
      }
    },
    async writeFilamentToTag() {
      if (!this.connected) return;
      this.busy = true;
      try {
        const fmt = this.filamentForm.format;
        if (fmt === 'openspool' || fmt === 'opentag3d') {
          const rec = fmt === 'openspool'
            ? encodeOpenSpoolNdefRecord(this.filamentForm)
            : encodeOpenTag3DNdefRecord(this.filamentForm);
          const res = await tags.writeNdef([rec], { passwordHex: this.writePassword, verify: this.writeVerify });
          this.notify(`Wrote ${fmt === 'openspool' ? 'OpenSpool' : 'OpenTag3D'} filament tag (${res.ndef_bytes}B) to ${res.chip}${res.verified ? ' (verified)' : ''}`);
        } else if (fmt === 'anycubic_ace') {
          const enc = encodeAnycubicAcePages(this.filamentForm);
          const res = await tags.writeRawType2Pages(enc.pages, { passwordHex: this.writePassword, verify: this.writeVerify });
          this.notify(`Wrote Anycubic ACE Pro filament pages (${res.pages_written} pages) to ${res.chip}${res.verified ? ' (verified)' : ''}`);
        } else if (fmt === 'creality_cfs') {
          const enc = encodeCrealityCfsBlocks(this.filamentForm);
          const res = await tags.writeMifareBlocks(enc.blocks, { keyHex: this.filamentForm.mifare_key_hex || 'FFFFFFFFFFFF', useBambuDerivedFallback: false });
          this.notify(`Wrote Creality CFS Sector 1 (${res.blocks_written} blocks) to ${res.chip} (${res.uid})`);
        } else if (fmt === 'bambu_lab') {
          const enc = encodeBambuTag(this.filamentForm, this.lastTag?.uid_compact || '04A1B2C3');
          const res = await tags.writeMifareBlocks(enc.dataBlocks, { keyHex: this.filamentForm.mifare_key_hex || 'FFFFFFFFFFFF', useBambuDerivedFallback: true });
          this.notify(`Wrote Bambu Lab data blocks (${res.blocks_written} blocks) to ${res.chip} (${res.uid}). Note: unsigned (stock AMS requires RSA-2048 signature).`, 'info');
        }
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },
    downloadFilamentBinary() {
      const fmt = this.filamentForm.format;
      const slug = `${this.filamentForm.material || 'filament'}-${normalizeHexColor(this.filamentForm.color_hex, '#FFFFFF').slice(1)}`.toLowerCase().replace(/[^a-z0-9_-]/g, '');
      if (fmt === 'openspool' || fmt === 'opentag3d') {
        const rec = fmt === 'openspool'
          ? encodeOpenSpoolNdefRecord(this.filamentForm)
          : encodeOpenTag3DNdefRecord(this.filamentForm);
        const ndefBytes = encodeRecords([rec]);
        this.downloadBlob(ndefBytes, `${fmt}-${slug}.ndef`, 'application/octet-stream');
      } else if (fmt === 'anycubic_ace') {
        const enc = encodeAnycubicAcePages(this.filamentForm);
        this.downloadBlob(enc.bytes, `anycubic-ace-${slug}.bin`, 'application/octet-stream');
      } else if (fmt === 'creality_cfs') {
        const enc = encodeCrealityCfsBlocks(this.filamentForm);
        this.downloadBlob(enc.bytes, `creality-cfs-${slug}.bin`, 'application/octet-stream');
      } else if (fmt === 'bambu_lab') {
        const enc = encodeBambuTag(this.filamentForm, this.lastTag?.uid_compact || '04A1B2C3');
        this.downloadBlob(enc.bytes, `bambu-spool-${slug}.bin`, 'application/octet-stream');
      }
    },
    saveTemplate() {
      if (this.writePrependLockTlv) {
        try {
          const lockOpts = this.resolveWriteLockTlvOptions();
          const payload = {
            records: this.writeRecords,
            prependLockTlv: true,
            lockTlvMode: this.writeLockTlvMode,
            lockTlvHex: lockOpts.lockTlvHex || '',
          };
          this.downloadBlob(JSON.stringify(payload, null, 2), 'ndef-layout.json', 'application/json');
          return;
        } catch (e) {
          this.notify(e.message, 'err');
          return;
        }
      }
      this.downloadBlob(JSON.stringify(this.writeRecords, null, 2), 'ndef-layout.json', 'application/json');
    },
    loadTemplate(ev) {
      const f = ev.target.files[0];
      if (!f) return;
      const rd = new FileReader();
      rd.onload = () => {
        try {
          const parsed = JSON.parse(rd.result);
          let recs = null;
          let hasLockTlv = false;
          let lockHex = '';
          let lockChip = '';
          let savedMode = '';
          if (Array.isArray(parsed)) {
            recs = parsed;
          } else if (parsed && typeof parsed === 'object') {
            if (Array.isArray(parsed.records) || parsed.ndef_hex || parsed.pages || parsed.sectors || parsed.format === 'field532-sealed-evidence-v1') {
              const tag = importTagJson(parsed);
              recs = tag.records || [];
              hasLockTlv = Boolean(tag.tlv_layout && tag.tlv_layout.has_lock_control) || Boolean(parsed.prependLockTlv);
              lockHex = parsed.lockTlvHex || (tag.tlv_layout && tag.tlv_layout.lock_control_hex) || '';
              lockChip = parsed.chip ? (tag.chip || '') : '';
              savedMode = parsed.lockTlvMode || '';
            }
          }
          if (!Array.isArray(recs)) throw new Error('Invalid JSON file');
          this.writeRecords = recs.map((r) => ({ ...r, _uid: this._recSeq++ }));
          this._syncLockTlvStateFromSource(hasLockTlv, lockHex, lockChip, savedMode);
          this.updateNdefSize();
          this.notify(`Loaded ${this.writeRecords.length} record(s)`);
        } catch { this.notify('Invalid JSON file', 'err'); }
      };
      rd.readAsText(f);
      ev.target.value = '';
    },
    downloadBlob(content, filename, mime) {
      const blob = new Blob([content], { type: mime });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      a.click();
    },
    copyText(txt) { navigator.clipboard.writeText(txt); this.notify('Copied to clipboard', 'info'); },

    // Hardware tab
    async runDiagnose(id, name) {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const extra = id === 0x00 ? new Uint8Array([1, 2, 3, 4]) : id === 0x07 ? new Uint8Array([1]) : new Uint8Array(0);
        const r = await driver.diagnose(id, extra);
        this.hwResult = `${name} -> RX: ${fmtHex(r)}`;
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async runAutoPoll() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await driver.inAutoPoll(1, 1, new Uint8Array([0x00, 0x03, 0x01, 0x04]));
        this.hwResult = res.length ? `AutoPoll found ${res.length} target(s): ${res.map((t) => `type=0x${t.type.toString(16)} ${fmtHex(t.data)}`).join(' | ')}` : 'AutoPoll: no targets found';
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async getGeneralStatus() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try { this.hwResult = JSON.stringify(await driver.getGeneralStatus()); }
      catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async setRf(on) {
      await this._stopEmuIfRunning();
      this.busy = true;
      try { await driver.setRfField(on); this.rfFieldOn = driver.rfFieldOn; this.notify(`RF Field ${on ? 'ON' : 'OFF'}`); }
      catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async applyRetries() {
      if (!this.connected || this.busy) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try { await driver.setMaxRetries(0x20, 0x01, this.rfRetries); this.notify(`Set passive retries = 0x${this.rfRetries.toString(16)}`); }
      catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async applyParameters() {
      if (!this.connected || this.busy) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try { await driver.setParameters(this.paramFlags); this.notify(`SetParameters = 0x${this.paramFlags.toString(16)}`); }
      catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    describeRegister(addrInput) {
      const doc = lookupRegisterDoc(addrInput);
      if (doc) return `${doc.addrHex} (${doc.name}): ${doc.summary}`;
      return '16-bit PN532 CIU (0x6301..0x633D) or 80C51 SFR (0xFFxx) register address in hex (e.g. 6302=CIU_TxMode, 6303=CIU_RxMode, 6305=CIU_TxAuto, 6307=CIU_Status1, 6316=CIU_RFCfg, 6318=CIU_CWGsP, 633D=CIU_BitFraming).';
    },
    async readReg() {
      if (!this.connected || this.busy) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const a = parseInt(this.regAddr.replace(/^0x/i, ''), 16);
        const vals = await driver.readRegister([a]);
        this.regVal = (vals[a] ?? 0).toString(16).toUpperCase().padStart(2, '0');
        const doc = lookupRegisterDoc(a);
        const namePart = doc ? ` (${doc.name})` : '';
        this.hwResult = `Register 0x${a.toString(16).toUpperCase().padStart(4, '0')}${namePart} = 0x${this.regVal}${doc ? ` - ${doc.summary}` : ''}`;
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async writeReg() {
      if (!this.connected || this.busy) return;
      const a = parseInt(this.regAddr.replace(/^0x/i, ''), 16);
      const v = parseInt(this.regVal.replace(/^0x/i, ''), 16);
      const doc = lookupRegisterDoc(a);
      const namePart = doc ? ` (${doc.name})` : '';
      const msg = `WARNING: Writing PN532 hardware register 0x${a.toString(16).toUpperCase().padStart(4, '0')}${namePart} = 0x${v.toString(16).toUpperCase().padStart(2, '0')}.\n\nWriting invalid CIU or SFR registers can hang the PN532 until power-cycled or put the RF transmitter out of spec. Continue?`;
      if (!window.confirm(msg)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        await driver.writeRegister([[a, v]]);
        this.hwResult = `Wrote Register 0x${a.toString(16).toUpperCase().padStart(4, '0')}${namePart} = 0x${v.toString(16).toUpperCase().padStart(2, '0')}`;
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async readGpio() {
      if (!this.connected || this.busy) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try { this.gpio = await driver.readGPIO(); }
      catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    dipSwitchInfo() {
      if (!this.gpio) return null;
      return decodeDipSwitchI0I1(this.gpio.i0i1);
    },
    formatBaudLabel(b) {
      const n = Number(b) || 115200;
      if (n >= 1000000) return `${(n / 1000000).toFixed(3).replace(/0+$/, '').replace(/\.$/, '')} Mbps Turbo`;
      if (n > 115200) return `${(n / 1000).toFixed(1).replace(/\.0$/, '')} kbps (${(n / 115200).toFixed(0)}x)`;
      return `${n.toLocaleString()} bps`;
    },
    async toggleGpioP3(bit) {
      if (!this.connected || this.busy || !this.gpio) return;
      if (!this.hwGpioArmed) { this.notify('Check "Arm GPIO Outputs" first to prevent accidental pin changes', 'err'); return; }
      const nulllabWarn = (this.boardProfile && !this.boardProfile.p3Routed)
        ? `\n\nNOTE: On the NULLLAB PN532 PCB, P3${bit} is unrouted (NC); use P71 (J1 MISO) or P72 (J1 SCK) for physical header output.`
        : '';
      if (!window.confirm(`ELECTRICAL WARNING: Toggle PN532 3.3V CMOS pin P3${bit}?\n\nEnsure nothing drawing >10mA or wired to IRQ/Reset is connected directly to P3${bit}.${nulllabWarn} Continue?`)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        await driver.writeGPIO(this.gpio.p3 ^ (1 << bit), null);
        this.gpio = await driver.readGPIO();
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async toggleGpioP7(bit) {
      if (!this.connected || this.busy || !this.gpio) return;
      if (!this.hwGpioArmed) { this.notify('Check "Arm GPIO Outputs" first to prevent accidental pin changes', 'err'); return; }
      const hdrPin = bit === 1 ? 'P71 (J1-4 MISO)' : 'P72 (J1-3 SCK)';
      if (!window.confirm(`ELECTRICAL WARNING: Toggle PN532 3.3V Port 7 pin ${hdrPin}?\n\nEnsure SPI mode is OFF (HSU mode 0,0) and nothing drawing >10mA is wired directly to ${hdrPin}. Continue?`)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        await driver.writeGPIO(null, (this.gpio.p7 & 0x06) ^ (1 << bit));
        this.gpio = await driver.readGPIO();
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async readRfGain() {
      if (!this.connected || this.busy) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const g = await getRfGain(driver);
        this.rfGainCode = g.code;
        this.rfGainLabel = `${g.label} (0x${g.raw.toString(16).toUpperCase().padStart(2, '0')})`;
        this.hwResult = `CIU_RFCfg (0x6316) = 0x${g.raw.toString(16).toUpperCase()} (${g.label})`;
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async applyRfGain() {
      if (!this.connected || this.busy) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const g = await setRfGain(driver, this.rfGainCode);
        this.rfGainLabel = `${g.label} (0x${g.raw.toString(16).toUpperCase().padStart(2, '0')})`;
        this.hwResult = `Set CIU_RFCfg (0x6316) to ${g.label}`;
        this.notify(`RF Receiver Gain set to ${g.label}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async applyHighSpeedBaud() {
      if (!this.connected || this.busy) return;
      const target = Number(this.hsBaud) || 115200;
      const bridgeWarn = (target === 1288000 && this.boardProfile && !this.boardProfile.supportsTurbo1288k)
        ? '\n\nNOTE: 1,288,000 bps (0x08) requires a >=1.3 Mbps UART bridge such as WCH CH343P (NULLLAB) or FTDI; legacy CH340/CP2102 bridges typically top out at 921,600 bps.'
        : '';
      const msg = `WARNING: Switching PN532 HSU serial baud rate to ${target.toLocaleString()} bps.${bridgeWarn}\n\nField532 will automatically re-open the host serial port and run a 3-burst Diagnose (0x00) loopback check. Continue?`;
      if (!window.confirm(msg)) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        await driver.setSerialBaudRate(target);
        this.baudrate = driver.currentBaudRate;
        const lb = await driver.verifyCommLoopback({ bursts: 3 });
        this.lastBaudCheck = { baud: this.baudrate, speedup: +(this.baudrate / 115200).toFixed(1), ...lb };
        if (!lb.ok) throw new Error(`Switched to ${target} bps, but loopback verification failed: ${lb.error}`);
        this.hwResult = `PN532 + Host Serial verified at ${this.baudrate.toLocaleString()} bps (${(this.baudrate / 115200).toFixed(1)}x · ${lb.burstsPassed}/${lb.burstsTotal} loopback OK · ${lb.avgRttMs} ms RTT)`;
        this.notify(`Switched & verified ${this.baudrate.toLocaleString()} bps (${lb.avgRttMs} ms loopback RTT)`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async autoNegotiateTurboBaud() {
      if (!this.connected || this.busy) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        // macOS AppleUSBCDCACMData over Web Serial reliably locks standard 921,600 bps (8x)
        // but cannot lock non-standard 1,288,000 bps; keep 1.288M for Linux/Windows/WebUSB.
        const isMacWebSerial = this.transportMode === 'webserial'
          && typeof navigator !== 'undefined'
          && /Mac/i.test(navigator.platform || navigator.userAgent || '');
        const candidates = (this.boardProfile && this.boardProfile.supportsTurbo1288k && !isMacWebSerial)
          ? [1288000, 921600, 460800, 230400, 115200]
          : [921600, 460800, 230400, 115200];
        const res = await driver.negotiateTurboBaud({ candidates, bursts: 3 });
        this.baudrate = res.baud;
        this.hsBaud = res.baud;
        this.lastBaudCheck = { baud: res.baud, speedup: res.speedup, ...res.loopback };
        const burstBytes = res.loopback.payloadBytes || 16;
        this.hwResult = `Auto-Turbo locked at ${res.baud.toLocaleString()} bps (${res.speedup}x · ${res.loopback.burstsPassed}/${res.loopback.burstsTotal} x ${burstBytes}B loopback OK · ${res.loopback.avgRttMs} ms RTT)`;
        this.notify(`Turbo HSU locked at ${res.baud.toLocaleString()} bps (${res.speedup}x, ${res.loopback.avgRttMs} ms RTT)`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async pulseHardwareResetAction() {
      if (!this.connected || this.busy) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const fw = await driver.pulseHardwareReset({ pulseMs: 25, bootMs: 45 });
        this.baudrate = driver.currentBaudRate || 115200;
        this.hsBaud = this.baudrate;
        this.lastBaudCheck = null;
        this.firmware = fw;
        this.hwResult = `RTS# Hardware Reset + Wakeup complete (${fw.icName} FW ${fw.firmware} @ ${this.baudrate.toLocaleString()} bps)`;
        this.notify(`PN532 reset & re-initialized (${fw.icName} FW ${fw.firmware})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async switchTransportFromDiag(nextMode) {
      if (!nextMode) return;
      this.connectionDiag = null;
      this.transportMode = nextMode;
      await this.connect();
    },
    async runDeviceCheck() {
      await this._stopEmuIfRunning();
      this.busy = true;
      this.selfTestRunning = true;
      try {
        this.selfTestReport = await runPn532SelfTest(driver);
        const v = this.selfTestReport.verdict;
        this.notify(`PN532 Device Check: ${v} (${this.selfTestReport.summary.passed}/${this.selfTestReport.summary.total} passed)`, v === 'FAIL' ? 'err' : 'ok');
      } catch (e) { this.notify(e.message, 'err'); }
      finally {
        this.selfTestRunning = false;
        this.busy = false;
      }
    },
    exportSelfTestReport(fmt = 'txt') {
      if (!this.selfTestReport) return;
      if (fmt === 'json') {
        this.downloadBlob(JSON.stringify(this.selfTestReport, null, 2), 'pn532-device-report.json', 'application/json');
      } else {
        this.downloadBlob(formatSelfTestReport(this.selfTestReport), 'pn532-device-report.txt', 'text/plain');
      }
    },
    async applySamMode() {
      if (!this.connected || this.busy) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        await driver.samConfiguration(this.samMode, 0x14, 0x01);
        this.hwResult = `SAMConfiguration mode = 0x0${this.samMode}`;
        this.notify(`SAM mode set to 0x0${this.samMode}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async applyAnalogPreset() {
      if (!this.connected || this.busy) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        if (this.analogPreset === 'timings') {
          await driver.rfConfiguration(0x02, new Uint8Array([0x00, 0x0B, 0x0A]));
          this.hwResult = 'RFConfiguration(0x02) Various Timings applied (ATR=102.4ms, Retry=51.2ms)';
        } else if (this.analogPreset === 'high_sens') {
          // 106k Type A high-sensitivity tuning (item 0x0A, 11 bytes per UM0701-02 §7.3.1: lower RxThreshold 0x55 & max RFCfg 0x79)
          await driver.rfConfiguration(0x0A, new Uint8Array([0x79, 0xF4, 0x3F, 0x11, 0x4D, 0x55, 0x61, 0x6F, 0x26, 0x62, 0x87]));
          this.hwResult = 'RFConfiguration(0x0A) 106k Type A High-Sensitivity Analog Profile applied (RFCfg=0x79, RxThreshold=0x55)';
        } else {
          await driver.rfConfiguration(0x0A, new Uint8Array([0x59, 0xF4, 0x3F, 0x11, 0x4D, 0x85, 0x61, 0x6F, 0x26, 0x62, 0x87]));
          this.hwResult = 'RFConfiguration(0x0A) Default 106k Type A Analog Profile applied';
        }
        this.notify('Applied RFConfiguration preset');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async testPowerDown() {
      if (!this.connected || this.busy) return;
      if (!window.confirm('Put PN532 into PowerDown (0x16) sleep mode with HSU wakeup enabled and immediately wake it back up?')) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const st = await driver.powerDown(0x10); // Bit 4 = HSU wakeup
        await sleep(80);
        await driver.wakeup();
        await driver.samConfiguration(0x01, 0x14, 0x01);
        this.hwResult = `PowerDown(0x16) status=0x${st.toString(16)} -> Woke up cleanly via HSU`;
        this.notify('PN532 PowerDown & HSU Wakeup succeeded');
      } catch (e) {
        await driver.wakeup().catch(() => {});
        this.notify(e.message, 'err');
      }
      finally { this.busy = false; }
    },
    async runRfRegTest() {
      if (!this.connected || this.busy) return;
      if (!window.confirm('RF COMPLIANCE WARNING: RFRegulationTest (0x58) emits a continuous 13.56 MHz unmodulated carrier wave for RF lab testing. Stop by toggling RF OFF or sending any command. Continue?')) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        await driver.rfRegulationTest(0x00);
        this.hwResult = 'RFRegulationTest (0x58) started (continuous 106k Type A wave). Click RF OFF to stop.';
        this.notify('RFRegulationTest active - click RF OFF when done', 'info');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async probeP2pDep() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await driver.inJumpForDEP(1, 2, 0);
        this.hwResult = `InJumpForDEP (0x56) -> ${fmtHex(r)}`;
        this.notify('P2P NFC-DEP probe completed', 'info');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },

    // ==================== CLONE & TOOLS COLLAPSIBLE CARDS ====================
    toggleCloneCard(id) {
      this.cloneCardsOpen[id] = !this.cloneCardsOpen[id];
    },
    async readThruAction(modeOverride = '') {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const mode = modeOverride || this.thruForm.mode || 'auto';
        const tag = await tags.readThruTag(mode, {
          debitKeyHex: this.thruForm.picopassKeyHex,
          maxBlocks: Number(this.thruForm.maxBlocks) || 32,
        });
        this._activateReadTag(tag, { pauseAutoRead: true });
        if (['st25tb', 'sr176', 'cts', 'picopass', 'cryptorf'].includes(tag.family)) {
          this.thruForm.writeMode = tag.family;
        }
        this.thruResult = `Read ${tag.chip} (${tag.protocol}) · UID: ${tag.uid || 'N/A'} · ${tag.pages?.length || 0} row(s) loaded into Read Tab & Memory Explorer`;
        this.tab = 'read';
        this.notify(`Read ${tag.chip} via InCommunicateThru`);
      } catch (e) {
        this.thruResult = `Error: ${e.message}`;
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },
    onThruWriteModeChange() {
      const m = this.thruForm.writeMode;
      const defaults = {
        st25tb: { addr: 7, hex: '11 22 33 44' },
        sr176: { addr: 4, hex: 'BEEF' },
        cts: { addr: 4, hex: 'C7 60 C7 61' },
        picopass: { addr: 6, hex: '01 02 03 04 05 06 07 08' },
        cryptorf: { addr: 0, hex: '41 54 38 38' },
      };
      if (defaults[m]) {
        this.thruForm.blockAddr = defaults[m].addr;
        this.thruForm.dataHex = defaults[m].hex;
      }
    },
    async writeThruBlockAction() {
      if (this.multiTargets && this.multiTargets.length > 1) { this.notify('Multiple tags detected on coil — leave only 1 tag on the reader before writing.', 'err'); return; }
      const m = this.thruForm.writeMode;
      const addr = Number(this.thruForm.blockAddr);
      if (!window.confirm(`Write ${this.thruForm.dataHex} to ${m.toUpperCase()} block/row ${addr} via PN532 InCommunicateThru?`)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.writeThruBlock(m, addr, this.thruForm.dataHex, {
          picopassMacHex: this.thruForm.picopassMacHex,
        });
        this.thruResult = `Wrote & verified ${res.chip} block ${res.page}: ${res.hex}`;
        this.notify(`Wrote ${res.chip} block ${res.page}`);
      } catch (e) {
        this.thruResult = `Write error: ${e.message}`;
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },
    async cloneThruAction() {
      if (this.multiTargets && this.multiTargets.length > 1) { this.notify('Multiple tags detected on coil — leave only 1 target tag on the reader before cloning.', 'err'); return; }
      if (!this.lastTag || !['st25tb', 'sr176', 'cts', 'picopass', 'cryptorf'].includes(this.lastTag.family)) {
        this.notify('Read or import an ST25TB, SR176, ASK CTS, PicoPass, or CryptoRF dump in the Read tab first', 'err');
        return;
      }
      if (!window.confirm(`Clone all writable user blocks from ${this.lastTag.chip} (${this.lastTag.uid || 'loaded dump'}) onto a target ${this.lastTag.family.toUpperCase()} tag on the reader?`)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const res = await tags.cloneThruTag(this.lastTag);
        this.thruResult = `Cloned & verified ${res.blocks_written} ${res.family.toUpperCase()} user block(s)`;
        this.notify(`Cloned ${res.blocks_written} ${res.family.toUpperCase()} user block(s)!`);
      } catch (e) {
        this.thruResult = `Clone error: ${e.message}`;
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },
    randomizeAimeAccessCode() {
      const rnd = new Uint8Array(19);
      if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(rnd);
      else for (let i = 0; i < 19; i++) rnd[i] = Math.floor(Math.random() * 256);
      let digits = '3'; // Standard Sega Aime / Amusement IC leading digit
      for (let i = 0; i < 19; i++) digits += String(rnd[i] % 10);
      this.aimeForm.accessCode = formatAimeAccessCode(digits);
    },

    loadAimeFromReadTab() {
      const code = this.lastTag?.proprietary_tag?.sega_aime?.access_code_formatted;
      if (code) {
        this.aimeForm.accessCode = code;
        this.notify(`Loaded Access Code ${code} from Read tab`, 'info');
      }
    },

    openAimeProvisioner() {
      const code = this.lastTag?.proprietary_tag?.sega_aime?.access_code_formatted;
      if (code) this.aimeForm.accessCode = code;
      this.tab = 'clone';
      this.cloneCardsOpen.clone_mfc = true;
      this.notify('Opened Sega Aime / Banapassport Provisioner in Clone & Tools #9', 'info');
    },

    async provisionSegaAimeAction() {
      if (this.multiTargets && this.multiTargets.length > 1) {
        this.notify('Multiple tags detected on coil — leave only 1 MIFARE Classic 1K card on the reader before provisioning.', 'err');
        return;
      }
      const clean = String(this.aimeForm.accessCode || '').replace(/[\s-]/g, '');
      if (!/^[0-9]{20}$/.test(clean) || /^0{20}$/.test(clean)) {
        this.notify('Enter a valid non-zero 20-digit decimal Sega Aime / Banapassport Access Code.', 'err');
        return;
      }
      const fmt = formatAimeAccessCode(clean);
      if (!window.confirm(`Provision MIFARE Classic 1K Sector 0 as a Sega Aime / Banapassport card?\n\nAccess Code (Block 2): ${fmt}\nSector 0 Key A (Block 3): 574343467632 ("WCCFv2")`)) {
        return;
      }
      await this._stopEmuIfRunning();
      this.busy = true;
      this.aimeResult = '';
      try {
        const res = await tags.provisionSegaAimeCard({
          accessCode: clean,
          currentKeyHex: this.aimeForm.currentKeyHex,
          customKeys: this.customKeys,
        });
        this.aimeForm.accessCode = res.accessCodeFormatted;
        this.aimeResult = `Provisioned & verified UID ${res.uid} -> Access Code ${res.accessCodeFormatted} (Key A 574343467632 "WCCFv2")`;
        this.notify(`Provisioned Sega Aime / Banapassport (${res.accessCodeFormatted})`);
        try {
          const refreshed = await tags.readTag({ customKeys: this.customKeys });
          this._activateReadTag(refreshed);
        } catch {}
      } catch (e) {
        this.aimeResult = `Error: ${e.message}`;
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },

    _resolveSnepNdefBytes() {
      const src = this.snepForm.source;
      if (src === 'write_tab') {
        if (!this.writeRecords.length) {
          throw new Error('Write tab has no NDEF records — add a record on the Write tab or switch Source to Quick URL / Text.');
        }
        return encodeRecords(this.writeRecords);
      }
      if (src === 'last_tag') {
        if (!this.lastTag || !this.lastTag.ndef_hex) {
          throw new Error('Last Read Tag has no NDEF payload to beam.');
        }
        return parseHex(this.lastTag.ndef_hex);
      }
      const text = String(this.snepForm.quickInput || '').trim();
      if (!text) throw new Error('Enter a URL or text message to beam.');
      if (/^https?:\/\//i.test(text)) {
        const isHttps = /^https:\/\//i.test(text);
        return encodeRecords([{
          kind: 'uri',
          prefix: isHttps ? 'https://' : 'http://',
          uri: text.replace(/^https?:\/\//i, ''),
        }]);
      }
      return encodeRecords([{ kind: 'text', lang: 'en', encoding: 'utf-8', text }]);
    },

    async beamSnepAction() {
      let ndefBytes;
      try {
        ndefBytes = this._resolveSnepNdefBytes();
      } catch (e) {
        this.notify(e.message, 'err');
        return;
      }
      await this._stopEmuIfRunning();
      this.busy = true;
      this.snepResult = 'Initiating ISO 18092 NFC-DEP + LLCP 1.1 CONNECT (SAP 0x04 urn:nfc:sn:snep)...';
      try {
        const res = await tags.beamSnepNdef(ndefBytes, {
          baudCode: Number(this.snepForm.baudCode) || 2,
          activeMode: Boolean(this.snepForm.activeMode),
          useServiceName: Boolean(this.snepForm.useServiceName),
          shouldStop: () => !this.busy,
        });
        this.snepResult = `SNEP PUT Success (0x81): Beamed ${res.sentBytes}B NDEF in ${res.fragments} LLCP I-PDU(s) @ ${res.baud} (${res.mode})`;
        this.notify(`SNEP Beam delivered (${res.sentBytes}B NDEF -> ${res.responseName})`);
      } catch (e) {
        this.snepResult = `Beam error: ${e.message}`;
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },

    async receiveSnepAction() {
      if (this.snepListening) {
        this.snepListening = false;
        return;
      }
      await this._stopEmuIfRunning();
      this.busy = true;
      this.snepListening = true;
      this.snepResult = 'Listening as NFCIP-1 LLCP 1.1 + SNEP v1.0 Target (ATR_RES 46 66 6D, SAK 0x40) — hold beaming device or second PN532 to coil...';
      try {
        const rx = await tags.receiveSnepNdef({
          timeoutMs: 10000,
          shouldStop: () => !this.snepListening,
        });
        if (rx.tag) {
          this._activateReadTag(rx.tag, { pauseAutoRead: true });
        }
        this.snepResult = `Received ${rx.ndefBytes.length}B NDEF (${rx.records.length} record(s), ${rx.fragments} LLCP I-PDU(s)) — loaded into Read tab & Memory Explorer.`;
        this.notify(`Received SNEP Beam (${rx.records.length} NDEF record(s), ${rx.ndefBytes.length}B)`);
      } catch (e) {
        if (this.snepListening) {
          this.snepResult = `Receive ended: ${e.message}`;
          this.notify(e.message, 'err');
        } else {
          this.snepResult = 'SNEP receiver stopped.';
        }
      } finally {
        this.snepListening = false;
        this.busy = false;
      }
    },

    inspectOrExportSnepBin(download = false) {
      try {
        const ndefBytes = this._resolveSnepNdefBytes();
        const wireBytes = buildLlcpSnepPutFrame(ndefBytes);
        const parsed = parseLlcpSnepCapture(wireBytes);
        if (parsed) {
          const snepTag = buildSnepTagObject(parsed, { sourceLabel: 'Generated LLCP 1.1 + SNEP v1.0 PUT Frame' });
          this._activateReadTag(snepTag, { pauseAutoRead: true });
        }
        if (download) {
          this.downloadBlob(wireBytes, 'llcp-snep-put-beam.bin', 'application/octet-stream');
          this.snepResult = `Exported ${wireBytes.length}B LLCP I-PDU + SNEP v1.0 PUT capture (${ndefBytes.length}B NDEF) and loaded into Memory Explorer.`;
          this.notify(`Exported llcp-snep-put-beam.bin (${wireBytes.length}B)`);
        } else {
          this.tab = 'read';
          this.snepResult = `Loaded ${wireBytes.length}B LLCP + SNEP v1.0 frame into Read tab & Memory Explorer.`;
          this.notify(`Loaded ${wireBytes.length}B LLCP + SNEP v1.0 wire frame in Read tab`);
        }
      } catch (e) {
        this.notify(e.message, 'err');
      }
    },

    setAllCloneCards(open) {
      const ids = [
        'clone_dup', 'clone_erase', 'clone_lock', 'clone_filament',
        'clone_pwd', 'clone_mirror', 'clone_ev1_i2c', 'clone_ulc',
        'clone_mfc', 'clone_magic', 'clone_trailer', 'clone_desfire',
        'clone_ntag424', 'clone_bac', 'clone_thru', 'clone_snep', 'clone_unbrick',
      ];
      const next = {};
      for (const id of ids) next[id] = Boolean(open);
      this.cloneCardsOpen = next;
    },

    // ==================== LABS ====================
    toggleLab(id) {
      this.labsOpen[id] = !this.labsOpen[id];
    },
    setAllLabs(open) {
      const ids = [
        'lab1', 'lab2', 'lab3', 'lab_watchdog', 'lab4', 'lab5', 'lab6', 'lab7', 'lab8',
        'lab9', 'lab10', 'lab11', 'lab12', 'lab13', 'lab14', 'lab15', 'lab16', 'lab17',
        'p2p', 'lab_docking', 'lab19', 'lab_kdf', 'lab20', 'lab21', 'lab_shmoo', 'lab_perimeter', 'lab27', 'lab28',
      ];
      const next = {};
      for (const id of ids) next[id] = Boolean(open);
      this.labsOpen = next;
    },
    async startFido2Emulation() {
      if (!this.connected) { this.notify('Connect a PN532 reader first', 'err'); return; }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      try {
        await fido2Emu.start({ uidHex: this.fido2EmuUid });
        this.notify('Virtual FIDO2 / U2F Security Key emulation active!');
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async stopFido2Emulation() {
      await fido2Emu.stop();
      this.notify('Virtual FIDO2 / U2F Security Key stopped', 'info');
    },
    async testFido2EmulationOffline() {
      try {
        this.fido2EmuTestResult = await fido2Emu.selfTestRegisterAndAuth();
        this.notify(`Virtual FIDO2/U2F P-256 self-test OK (Counter #${this.fido2EmuTestResult.counter})`);
      } catch (e) { this.notify(e.message, 'err'); }
    },
    clearFido2EmuCredentials() {
      fido2Emu.clearCredentials();
      this.fido2EmuTestResult = null;
      this.notify('Cleared virtual FIDO2/U2F credentials', 'info');
    },
    async runMifarePrngAudit() {
      if (!this.connected || this.busy) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.prngAuditResult = await auditMifareClassicPrng(driver, {
          samples: this.prngAuditSamples,
          block: this.prngAuditBlock,
        });
        this.notify(this.prngAuditResult.label, this.prngAuditResult.severity === 'ok' ? 'ok' : 'info');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async ntag424EnableRandomIdAction() {
      if (!this.connected || this.busy) return;
      if (!confirm('Enable NTAG 424 DNA Random ID (RID, SetConfiguration 0x5C)? Once enabled, the tag advertises a random 4-byte 08 XX XX XX UID (real 7B UID remains readable via GetCardUID 0x51). Proceed?')) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const targets = await driver.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
        if (!targets.length) throw new Error('No NTAG 424 DNA tag detected');
        await ntag424SetConfiguration(driver, targets[0].tg, {
          option: 0x00,
          configBytes: new Uint8Array([0x02]),
          keyNo: 0,
          keyHex: this.sunForm.fileReadKeyHex || NTAG424_ZERO_KEY_HEX,
        });
        this.notify('NTAG 424 DNA Random ID (RID) enabled via SetConfiguration 0x5C');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    ntag424EncryptFileAction() {
      try {
        const uid = parseHex(this.ntag424SimForm.uidHex || '04112233445566');
        const key = parseHex(this.sunForm.fileReadKeyHex || NTAG424_ZERO_KEY_HEX);
        const raw = new TextEncoder().encode(this.ntag424EncFilePlain || '');
        const padLen = Math.max(16, Math.ceil(raw.length / 16) * 16);
        const padded = new Uint8Array(padLen);
        padded.set(raw);
        const res = encryptNtag424SdmFileData({
          uidBytes: uid,
          counter: Number(this.ntag424SimForm.counter) || 1,
          sdmFileReadKeyBytes: key,
          plainBytes: padded,
        });
        this.ntag424EncFileHex = res.encHex;
        this.ntag424EncFileOut = `Encrypted (${padLen}B, KSesEnc=${res.kSesEncHex.slice(0, 12)}...): ${res.encHex}`;
      } catch (e) { this.notify(e.message, 'err'); }
    },
    ntag424DecryptFileAction() {
      try {
        const uid = parseHex(this.ntag424SimForm.uidHex || '04112233445566');
        const key = parseHex(this.sunForm.fileReadKeyHex || NTAG424_ZERO_KEY_HEX);
        const res = decryptNtag424SdmFileData({
          uidBytes: uid,
          counter: Number(this.ntag424SimForm.counter) || 1,
          sdmFileReadKeyBytes: key,
          encHex: this.ntag424EncFileHex,
        });
        this.ntag424EncFileOut = `Decrypted UTF-8: "${res.text}" (Hex: ${res.plainHex})`;
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async toggleRfSniffer() {
      if (this.rfSnifferRunning) {
        this.rfSnifferRunning = false;
        return;
      }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.rfSnifferRunning = true;
      this.rfSnifferSamples = [];
      this.rfSnifferHits = 0;
      try {
        await driver.setRfField(false);
        this.rfFieldOn = false;
        while (this.rfSnifferRunning && this.connected) {
          const s = await sampleExternalRfField(driver);
          if (s.detected) {
            this.rfSnifferHits++;
            if (this.rfSnifferAudio) playGeigerClick();
          }
          this.rfSnifferSamples.push(s.detected ? 1 : 0);
          if (this.rfSnifferSamples.length > 60) this.rfSnifferSamples.shift();
          await sleep(50);
        }
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.rfSnifferRunning = false;
        await driver.setRfField(true).catch(() => {});
        this.rfFieldOn = driver.rfFieldOn;
      }
    },
    ookMorsePreview() {
      return encodeMorse(this.ookText);
    },
    async runOokTransmit() {
      if (this.ookRunning) { this.ookRunning = false; return; }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.ookRunning = true;
      try {
        if (this.ookMode === 'morse') {
          const r = await transmitOokMorse(driver, this.ookText, { dotMs: this.ookSpeedMs, shouldStop: () => !this.ookRunning });
          this.ookLastInfo = `Morse TX complete: "${r.text}" (${r.morse}, ${r.transitions} carrier edges)`;
        } else {
          const r = await transmitOokData(driver, this.ookText, { bitMs: this.ookSpeedMs, shouldStop: () => !this.ookRunning });
          this.ookLastInfo = `OOK Data TX complete: ${r.bytes}B (${r.bits} bits @ ~${r.baud} bps)`;
        }
        this.notify('13.56 MHz OOK transmission finished');
      } catch (e) { this.notify(e.message, 'err'); }
      finally {
        this.ookRunning = false;
        await driver.setRfField(true).catch(() => {});
        this.rfFieldOn = driver.rfFieldOn;
      }
    },
    async runOokReceive() {
      if (this.ookRxRunning) { this.ookRxRunning = false; return; }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.ookRxRunning = true;
      this.ookLastInfo = 'Listening for 13.56 MHz OOK start bit (up to 4s)…';
      try {
        const r = await receiveOokMessage(driver, { bitMs: this.ookSpeedMs, maxBits: 88, shouldStop: () => !this.ookRxRunning });
        if (!r.synced) {
          this.ookLastInfo = 'No external 13.56 MHz OOK carrier detected within 4s.';
        } else {
          this.ookLastInfo = `RX (${r.bits.length} bits): "${r.text}" [${r.hex}]`;
          this.notify(`Decoded OOK RX: ${r.text || r.hex}`);
        }
      } catch (e) { this.notify(e.message, 'err'); }
      finally {
        this.ookRxRunning = false;
        this.rfFieldOn = driver.rfFieldOn;
      }
    },
    async calibrateRadar() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await sweepAntennaImpedance(driver, null);
        this.radarBaseline = r.matrix;
        this.radarResult = r;
        this.notify(`Calibrated baseline (${r.triggered}/16 thresholds)`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async sweepRadar() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.radarResult = await sweepAntennaImpedance(driver, this.radarBaseline);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async togglePresenceWatchdog() {
      if (this.presenceRunning) { this.presenceRunning = false; this.presenceState = 'idle'; return; }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.presenceRunning = true;
      this.presenceState = 'absent';
      const wantUid = this.presenceUid.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
      try {
        while (this.presenceRunning && this.connected) {
          try {
            const tgs = await driver.inListPassiveTarget(1, 0x00, new Uint8Array(0), 250);
            const gotUid = tgs.length ? fmtHex(tgs[0].uid).replace(/\s+/g, '') : '';
            const present = Boolean(gotUid && (!wantUid || gotUid === wantUid));
            const ts = new Date().toTimeString().slice(0, 8);
            if (present && this.presenceState !== 'present') {
              this.presenceState = 'present';
              this.presenceLog.unshift(`${ts}  ENTER  UID=${gotUid}`);
              if (this.presenceAudio) playTone(980, 90, 0.1);
              if (this.presenceCopyUid && navigator.clipboard) navigator.clipboard.writeText(gotUid).catch(() => {});
              if (this.presenceWebhook.trim()) {
                fetch(this.presenceWebhook.trim(), {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ event: 'enter', uid: gotUid, ts: new Date().toISOString() }),
                }).catch(() => {});
              }
              if (this.gpioRule.armed && (!this.gpioRule.uid || gotUid === this.gpioRule.uid.replace(/[^0-9a-fA-F]/g, '').toUpperCase())) {
                await triggerGpioRule(driver, this.gpioRule).catch(() => {});
              }
            } else if (!present && this.presenceState === 'present') {
              this.presenceState = 'absent';
              this.presenceLog.unshift(`${ts}  LEAVE`);
              if (this.presenceAudio) playTone(440, 110, 0.08);
            }
            if (this.presenceLog.length > 25) this.presenceLog.pop();
          } catch {}
          await sleep(300);
        }
      } finally {
        this.presenceRunning = false;
        this.presenceState = 'idle';
      }
    },
    async readCwPower() {
      try {
        const g = await getCwConductance(driver);
        this.cwLevel = g.level;
        this.notify(`CIU_CWGsP = ${g.level}/63 (${g.pct}%)`, 'info');
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async applyCwPower() {
      try {
        const g = await setCwConductance(driver, this.cwLevel);
        this.rfFieldOn = true;
        this.notify(`RF Carrier Power set to ${g.level}/63 (${g.pct}%)`);
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async toggleCwBreathing() {
      if (this.cwBreathing) { this.cwBreathing = false; return; }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.cwBreathing = true;
      const orig = (await getCwConductance(driver).catch(() => ({ level: 63 }))).level;
      let phase = 0;
      try {
        while (this.cwBreathing && this.connected) {
          const lvl = Math.round(((Math.sin(phase) + 1) / 2) * 55) + 8;
          this.cwLevel = lvl;
          await setCwConductance(driver, lvl);
          phase += 0.35;
          await sleep(60);
        }
      } catch (e) { this.notify(e.message, 'err'); }
      finally {
        this.cwBreathing = false;
        await setCwConductance(driver, orig).catch(() => {});
        this.cwLevel = orig;
      }
    },
    async readSramBridge() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.sramOutput = await readNtagI2cSram(driver);
        this.notify('Read 64-byte NTAG I2C Plus SRAM pass-through buffer');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async writeSramBridge() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await writeNtagI2cSram(driver, this.sramInput, this.sramAsHex);
        this.notify(`Streamed ${r.bytesWritten}B into NTAG I2C Plus SRAM buffer`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async testGpioRuleNow() {
      const targetPin = this.gpioRule.pin || `P3${this.gpioRule.pinBit}`;
      if (!window.confirm(`WARNING: Fire GPIO automation rule on pin ${targetPin} (${this.gpioRule.action})? Confirm external wiring is safe.`)) return;
      try {
        const res = await triggerGpioRule(driver, this.gpioRule);
        this.notify(`Triggered ${res.pin || targetPin} (${this.gpioRule.action})`);
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async harvestTrng() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.trngResult = await harvestCardEntropy(driver, this.trngBytes);
        this.notify(`Harvested ${this.trngResult.bytes.length}B TRNG entropy (H=${this.trngResult.shannonEntropy} bits/B)`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async runRfBenchmark() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.benchResult = await benchmarkRfCoupling(driver, { trials: 10, sweepGains: this.benchSweepGains });
        this.notify(`RF Benchmark best: ${this.benchResult.best.label} (${this.benchResult.best.successPct}%)`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async runWalletTest() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.walletResult = await testWalletShielding(driver);
        this.notify(this.walletResult.verdict, this.walletResult.totalFound ? 'info' : 'ok');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async checkTagTamper() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.tamperResult = await readTagTamperStatus(driver);
        if (this.lastTag) this.lastTag.tamper_status = this.tamperResult;
        this.notify(`NTAG 213 TT: ${this.tamperResult.state}`, this.tamperResult.intact ? 'ok' : 'err');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    selectEcpPreset() {
      const p = this.ecpPresets.find((x) => x.id === this.ecpSelected);
      if (p) this.ecpCustomHex = p.hex;
    },
    buildCustomEcp2() {
      this.ecpCustomHex = buildAppleEcp2Frame({
        terminalType: this.ecpTermType, subType: this.ecpSubType, tciHex: this.ecpTciHex,
      });
    },
    ecpDecodedSummary() {
      try { return decodeAppleEcpFrame(this.ecpCustomHex).summary; } catch (e) { return e.message; }
    },
    async fireAppleEcp() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await sendAppleEcpFrame(driver, this.ecpCustomHex);
        this.ecpResult = `Sent ${r.name} [${r.frameHex}] -> ${r.statusText}${r.dataHex ? (' RX: ' + r.dataHex) : ''}`;
        this.notify(`Sent Apple ECP (${r.name})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async toggleEcpPollLoop() {
      if (this.ecpLoopRunning) { this.ecpLoopRunning = false; return; }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.ecpLoopRunning = true;
      this.ecpResult = 'Polling with Apple ECP wakeup + Type A detection… Hold iPhone/Watch near PN532.';
      try {
        while (this.ecpLoopRunning && this.connected) {
          try {
            const r = await sendEcpAndPollCycle(driver, this.ecpCustomHex);
            if (r.wokeDevice) {
              this.ecpResult = `WOKE DEVICE! UID=${r.uid} · ATQA=${r.atqa} · SAK=${r.sak}`;
              this.notify(`Apple ECP woke device (UID ${r.uid})`);
            }
          } catch {}
          await sleep(180);
        }
      } finally {
        this.ecpLoopRunning = false;
      }
    },
    async writeStegoVault() {
      const encMode = Boolean(String(this.stegoPassphrase || '').length);
      if (!window.confirm(`Write ${encMode ? 'AES-128 encrypted' : 'unencrypted'} post-0xFE vault into unused Type 2 pages AFTER the 0xFE NDEF terminator? Existing visible NDEF records remain untouched.`)) return;
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await writeStegoVaultToTag(driver, this.stegoSecret, this.stegoPassphrase);
        this.stegoResult = `Wrote ${r.vaultBytes}B ${r.encrypted ? 'AES-128 encrypted' : 'unencrypted'} vault at Page ${r.startPage} (${r.freeAfterFe}B available after 0xFE)`;
        this.notify(`Wrote ${r.encrypted ? 'AES-128 encrypted' : 'unencrypted'} post-0xFE vault!`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async readStegoVault() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const r = await readStegoVaultFromTag(driver, this.stegoPassphrase);
        this.stegoResult = `${r.encrypted ? 'Decrypted AES-128' : 'Unencrypted'} (${r.byteLength}B): ${r.plaintext}`;
        this.notify(r.encrypted ? 'Decrypted post-0xFE vault!' : 'Read unencrypted post-0xFE vault!');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async runForensicsScan() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.forensicsResult = await runDeepTagForensics(driver);
        this.notify(`Forensics: ${this.forensicsResult.classification} (${this.forensicsResult.confidence})`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    exportForensics(fmt = 'txt') {
      if (!this.forensicsResult) return;
      if (fmt === 'json') {
        this.downloadBlob(JSON.stringify(this.forensicsResult, null, 2), `forensics-${this.forensicsResult.uidCompact || 'tag'}.json`, 'application/json');
      } else {
        this.downloadBlob(formatForensicsReport(this.forensicsResult), `forensics-${this.forensicsResult.uidCompact || 'tag'}.txt`, 'text/plain');
      }
    },
    async readTransitHistory() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.transitResult = await readFeliCaTransitHistory(driver, 6);
        this.notify(`FeliCa Transit: ${this.transitResult.rides.length} record(s), Balance ¥${this.transitResult.latestBalanceYen ?? '?'}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    _encodeDynamicLine(line, tapNum) {
      const rendered = String(line || '')
        .replace(/\{\{COUNT\}\}/g, String(tapNum))
        .replace(/\{\{TIME\}\}/g, new Date().toTimeString().slice(0, 8));
      if (/^https?:\/\//i.test(rendered)) {
        const isHttps = /^https:\/\//i.test(rendered);
        return encodeRecords([{ kind: 'uri', prefix: isHttps ? 'https://' : 'http://', uri: rendered.replace(/^https?:\/\//i, '') }]);
      }
      return encodeRecords([{ kind: 'text', lang: 'en', text: rendered }]);
    },
    async toggleDynamicEmulator() {
      if (this.dynEmuActive) {
        emulator.onTapComplete = null;
        this.dynEmuActive = false;
        await emulator.stop();
        this.notify('Dynamic rotating emulator stopped', 'info');
        return;
      }
      const lines = this.dynEmuQueue.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      if (!lines.length) { this.notify('Add at least one line to the rotating payload queue', 'err'); return; }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.dynEmuIndex = 0;
      this.dynEmuActive = true;
      emulator.onTapComplete = (tapCount) => {
        this.dynEmuIndex = tapCount % lines.length;
        return this._encodeDynamicLine(lines[this.dynEmuIndex], tapCount + 1);
      };
      try {
        await emulator.start(this._encodeDynamicLine(lines[0], 1), { protocol: 'type4', uidHex: this.emuUid, writable: false });
        this.notify(`Dynamic Emulator active (${lines.length} rotating payloads) - tap phone!`);
      } catch (e) {
        emulator.onTapComplete = null;
        this.dynEmuActive = false;
        this.notify(e.message, 'err');
      }
    },
    async runDualLaunchCheck() {
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        this.launchResult = await checkDualLaunchKey(driver, this.launchKeyA, this.launchKeyB);
        if (this.launchResult.unlocked) {
          if (this.presenceAudio) playTone(1180, 140, 0.12);
          const hookUrl = (this.launchWebhook || this.presenceWebhook || '').trim();
          if (hookUrl) {
            fetch(hookUrl, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ event: 'dual_launch_unlock', mode: 'simultaneous', uids: this.launchResult.presentUids, ts: new Date().toISOString() }),
            }).catch(() => {});
          }
          if (this.gpioRule.armed) await triggerGpioRule(driver, this.gpioRule).catch(() => {});
          this.notify('DUAL-KEY LAUNCH UNLOCKED! Both tags present simultaneously!');
        } else {
          this.notify(`Dual-Key Locked (Key A=${this.launchResult.hasA ? 'OK' : 'Missing'}, Key B=${this.launchResult.hasB ? 'OK' : 'Missing'})`, 'info');
        }
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    async toggleDualLaunchArm() {
      if (this.launchArmed) {
        this.launchArmed = false;
        this.launchWatchState = 'idle';
        this.notify('Dual-Card UID Lockout webhook disarmed', 'info');
        return;
      }
      if (!this.connected) { this.notify('Connect PN532 first', 'err'); return; }
      if (!this.launchKeyA.trim() || !this.launchKeyB.trim()) {
        this.notify('Enter both Card A UID and Card B UID before arming', 'err');
        return;
      }
      this.autoRead = false;
      await this._stopAllBackgroundLoops();
      this.launchArmed = true;
      this.launchWatchState = 'running';
      this.notify('Dual-Card UID Lockout ARMED — waiting for simultaneous stack', 'info');
      let ticks = 0;
      let wasUnlocked = false;
      const prevRetries = Number.isInteger(driver.passiveActivationRetries) ? driver.passiveActivationRetries : 0x20;
      try {
        while (this.launchArmed && this.connected) {
          ticks++;
          try {
            if (this.launchResult && this.launchResult.presentUids && this.launchResult.presentUids.length > 0 && ticks % 4 === 0) {
              try { await driver.setRfField(false, false, { quiet: true }); await sleep(25); } catch {}
              finally { await driver.setRfField(true, false, { quiet: true }).catch(() => {}); }
              await sleep(10);
            }
            await driver.ensurePassiveRetries(0x03, { quiet: true });
            const res = await checkDualLaunchKey(driver, this.launchKeyA, this.launchKeyB);
            this.launchResult = res;
            if (res.unlocked) {
              this.launchWatchState = 'triggered';
              const now = Date.now();
              if (!wasUnlocked && (now - this.launchLastTriggerTs > 3000)) {
                this.launchLastTriggerTs = now;
                if (this.presenceAudio) playTone(1180, 140, 0.12);
                const hookUrl = (this.launchWebhook || this.presenceWebhook || '').trim();
                if (hookUrl) {
                  fetch(hookUrl, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ event: 'dual_launch_unlock', mode: 'simultaneous', uids: res.presentUids, ts: new Date().toISOString() }),
                  }).catch(() => {});
                }
                if (this.gpioRule.armed) await triggerGpioRule(driver, this.gpioRule).catch(() => {});
                this.notify('ARMED DUAL-CARD LOCKOUT TRIGGERED! Both UIDs present simultaneously!');
              }
              wasUnlocked = true;
            } else {
              wasUnlocked = false;
              if (this.launchArmed) this.launchWatchState = 'running';
            }
          } catch {}
          await sleep(160);
        }
      } finally {
        await driver.ensurePassiveRetries(prevRetries, { quiet: true }).catch(() => {});
        this.launchArmed = false;
        this.launchWatchState = 'idle';
      }
    },

    // =========================================================================
    // ASYMMETRIC KEYPAIR, SIGNING & ENCRYPTED CARD LAB (field532:crypto)
    // =========================================================================
    async kpParsePrivateInput() {
      this.kp.privError = '';
      if (!this.kp.privInput.trim()) { this.kp.privParsed = null; return; }
      try {
        const parsed = await parseAnyKey(this.kp.privInput, { hintAlg: this.kp.genAlg, hintRole: 'private' });
        if (parsed.role !== 'private') throw new Error('That looks like a Public Key. Paste a Private Key here.');
        this.kp.privParsed = parsed;
        if (parsed.label && !this.kp.label) this.kp.label = parsed.label;
        if (!this.kp.pubInput.trim() && parsed.publicBytes) {
          this.kp.pubParsed = {
            role: 'public',
            format: `Derived from ${parsed.format}`,
            alg: parsed.alg,
            algLabel: parsed.algLabel,
            publicBytes: parsed.publicBytes,
            keyIdHex: parsed.keyIdHex,
            label: parsed.label || this.kp.label,
          };
          this.kp.pubInput = formatPublicKeySsh(parsed.alg, parsed.publicBytes, parsed.label || this.kp.label);
        }
      } catch (e) {
        this.kp.privParsed = null;
        this.kp.privError = e.message;
      }
    },
    async kpParsePublicInput() {
      this.kp.pubError = '';
      if (!this.kp.pubInput.trim()) { this.kp.pubParsed = null; return; }
      try {
        const parsed = await parseAnyKey(this.kp.pubInput, { hintAlg: this.kp.genAlg, hintRole: 'public' });
        if (parsed.role === 'private' && parsed.publicBytes) {
          this.kp.pubParsed = {
            role: 'public',
            format: `Public part of ${parsed.format}`,
            alg: parsed.alg,
            algLabel: parsed.algLabel,
            publicBytes: parsed.publicBytes,
            keyIdHex: parsed.keyIdHex,
            label: parsed.label || '',
          };
        } else {
          this.kp.pubParsed = parsed;
        }
        if (parsed.label && !this.kp.label) this.kp.label = parsed.label;
      } catch (e) {
        this.kp.pubParsed = null;
        this.kp.pubError = e.message;
      }
    },
    async kpGeneratePair() {
      try {
        const pair = await generateKeypair(this.kp.genAlg, this.kp.label.trim());
        this.kp.privInput = pair.privateText;
        this.kp.pubInput = pair.publicText;
        this.kp.privError = '';
        this.kp.pubError = '';
        this.kp.privParsed = {
          role: 'private', format: `Generated ${pair.algLabel}`, alg: pair.alg, algLabel: pair.algLabel,
          privateBytes: pair.privateBytes, publicBytes: pair.publicBytes, keyIdHex: pair.keyIdHex, label: pair.label,
        };
        this.kp.pubParsed = {
          role: 'public', format: `Generated ${pair.algLabel}`, alg: pair.alg, algLabel: pair.algLabel,
          publicBytes: pair.publicBytes, keyIdHex: pair.keyIdHex, label: pair.label,
        };
        this.notify(`Generated ${pair.algLabel} keypair (Key ID ${pair.keyIdHex.slice(0, 8)})`);
      } catch (e) { this.notify(e.message, 'err'); }
    },
    kpImportKeyFile(role, ev) {
      const f = ev.target.files[0];
      if (!f) return;
      const rd = new FileReader();
      rd.onload = async () => {
        const text = String(rd.result || '');
        if (role === 'private') {
          this.kp.privInput = text;
          await this.kpParsePrivateInput();
        } else {
          this.kp.pubInput = text;
          await this.kpParsePublicInput();
        }
      };
      rd.readAsText(f);
      ev.target.value = '';
    },
    kpClearKeys() {
      this.kp.privInput = '';
      this.kp.pubInput = '';
      this.kp.privParsed = null;
      this.kp.pubParsed = null;
      this.kp.privError = '';
      this.kp.pubError = '';
      this.kp.privCardPassword = '';
      this.kp.sessionPrivPassword = '';
      this.kp.lastDetectedCard = null;
      this.kp.slotA = null;
      this.kp.slotB = null;
      this.kp.matchResult = null;
      this.notify('Cleared keypair lab state', 'info');
    },
    kpRequestPassword(reason = 'Enter password to unlock Private Key card') {
      if (this.kp.rememberPrivPassword && this.kp.sessionPrivPassword) {
        return Promise.resolve(this.kp.sessionPrivPassword);
      }
      return new Promise((resolve) => {
        this.kp.promptPasswordReason = reason;
        this.kp.promptPasswordInput = '';
        this.kp._pendingPwdResolve = resolve;
        this.kp.promptPasswordOpen = true;
      });
    },
    kpSubmitPasswordPrompt() {
      const pwd = this.kp.promptPasswordInput;
      this.kp.promptPasswordOpen = false;
      this.kp.promptPasswordInput = '';
      if (this.kp.rememberPrivPassword && pwd) {
        this.kp.sessionPrivPassword = pwd;
      }
      const res = this.kp._pendingPwdResolve;
      this.kp._pendingPwdResolve = null;
      if (res) res(pwd);
    },
    kpCancelPasswordPrompt() {
      this.kp.promptPasswordOpen = false;
      this.kp.promptPasswordInput = '';
      const res = this.kp._pendingPwdResolve;
      this.kp._pendingPwdResolve = null;
      if (res) res(null);
    },
    async _kpUnlockIfNeeded(decoded, uid = '') {
      if (!decoded.passwordProtected) {
        return unlockPrivateKeyCardRecord(decoded, '');
      }
      for (let attempt = 0; attempt < 3; attempt++) {
        const pwd = await this.kpRequestPassword(
          attempt === 0
            ? `Password required for Private Key card (${decoded.algLabel}, Key ${decoded.keyIdHex.slice(0, 8)}${uid ? `, UID ${uid}` : ''})`
            : 'Incorrect password. Try again to unlock Private Key card:',
        );
        if (pwd === null) return null;
        try {
          return await unlockPrivateKeyCardRecord(decoded, pwd);
        } catch (e) {
          if (e.code === 'INVALID_PASSWORD') {
            this.kp.sessionPrivPassword = '';
            this.notify('Incorrect Private Key card password', 'err');
            continue;
          }
          throw e;
        }
      }
      return null;
    },
    async kpWriteRecordToTag(cryptoRec, description = 'Field532 Crypto Card') {
      if (!this.connected) { this.notify('Connect PN532 first', 'err'); return; }
      await this._stopAllBackgroundLoops();
      this.busy = true;
      try {
        let existingOthers = [];
        if (this.kp.preserveNdef) {
          try {
            const existing = await tags.readTag({ passwordHex: this.readPassword, timeoutMs: 2500 });
            if (existing && Array.isArray(existing.records) && existing.records.length) {
              existingOthers = existing.records.filter((r) => r.kind !== 'f532_crypto');
            }
          } catch {}
        }
        if (this.kp.hideAfterFe) {
          const hiddenBlob = packHiddenF532Crypto(cryptoRec);
          await tags.writeNdef(existingOthers, {
            passwordHex: this.readPassword,
            hiddenMode: 'raw',
            hiddenText: fmtHex(hiddenBlob),
            hiddenAsHex: true,
          });
          this.notify(`Wrote ${description} hidden after 0xFE (${hiddenBlob.length}B, invisible to phones${existingOthers.length ? `, preserved ${existingOthers.length} visible NDEF record(s)` : ''})`);
        } else {
          const recordsToWrite = [...existingOthers, cryptoRec];
          const res = await tags.writeNdef(recordsToWrite, { passwordHex: this.readPassword });
          this.notify(`Wrote ${description} (${res.ndef_bytes}B NDEF${recordsToWrite.length > 1 ? `, mixed with ${recordsToWrite.length - 1} other record(s)` : ''})`);
        }
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.busy = false;
      }
    },
    kpSendRecordToWriteTab(cryptoRec) {
      this.writeRecords = [...this.writeRecords, cryptoRec];
      this.tab = 'write';
      this.notify('Added Field532 Crypto record to Write tab — mix with other NDEF records and write!');
    },
    async kpWritePrivateCard(toWriteTab = false) {
      if (!this.kp.privParsed) await this.kpParsePrivateInput();
      if (!this.kp.privParsed) { this.notify('Paste or generate a Private Key first', 'err'); return; }
      try {
        const rec = await buildPrivateKeyCardRecord({
          alg: this.kp.privParsed.alg,
          publicBytes: this.kp.privParsed.publicBytes,
          privateBytes: this.kp.privParsed.privateBytes,
          label: this.kp.label.trim() || this.kp.privParsed.label || '',
          password: this.kp.privCardPassword,
        });
        if (toWriteTab) { this.kpSendRecordToWriteTab(rec); return; }
        await this.kpWriteRecordToTag(rec, `Private Key Card (${this.kp.privParsed.algLabel}${this.kp.privCardPassword ? ', Password Protected' : ''})`);
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async kpWritePublicCard(toWriteTab = false) {
      if (!this.kp.pubParsed) await this.kpParsePublicInput();
      const pubObj = this.kp.pubParsed || (this.kp.privParsed ? { alg: this.kp.privParsed.alg, algLabel: this.kp.privParsed.algLabel, publicBytes: this.kp.privParsed.publicBytes, label: this.kp.privParsed.label } : null);
      if (!pubObj) { this.notify('Paste or generate a Public Key first', 'err'); return; }
      try {
        const rec = buildPublicKeyCardRecord({
          alg: pubObj.alg,
          publicBytes: pubObj.publicBytes,
          label: this.kp.label.trim() || pubObj.label || '',
        });
        if (toWriteTab) { this.kpSendRecordToWriteTab(rec); return; }
        await this.kpWriteRecordToTag(rec, `Public Key Card (${pubObj.algLabel})`);
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async kpWriteSignedCard(toWriteTab = false) {
      if (!this.kp.privParsed) await this.kpParsePrivateInput();
      if (!this.kp.privParsed) { this.notify('Load or read a Private Key first to sign', 'err'); return; }
      if (!this.kp.messageText) { this.notify('Enter a message to sign', 'err'); return; }
      try {
        const rec = await buildSignedDataCardRecord({
          alg: this.kp.privParsed.alg,
          publicBytes: this.kp.privParsed.publicBytes,
          privateBytes: this.kp.privParsed.privateBytes,
          message: this.kp.messageText,
          label: this.kp.label.trim() || this.kp.privParsed.label || '',
        });
        if (toWriteTab) { this.kpSendRecordToWriteTab(rec); return; }
        await this.kpWriteRecordToTag(rec, `Signed Data Card (${this.kp.privParsed.algLabel})`);
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async kpWriteKeySealedCard(toWriteTab = false) {
      if (!this.kp.privParsed) await this.kpParsePrivateInput();
      if (!this.kp.privParsed) { this.notify('Load or read a Private Key first to seal & sign', 'err'); return; }
      if (!this.kp.messageText) { this.notify('Enter a message to seal for Public Key cardholders', 'err'); return; }
      try {
        const rec = await buildKeySealedCardRecord({
          alg: this.kp.privParsed.alg,
          publicBytes: this.kp.privParsed.publicBytes,
          privateBytes: this.kp.privParsed.privateBytes,
          message: this.kp.messageText,
          label: this.kp.label.trim() || this.kp.privParsed.label || '',
        });
        if (toWriteTab) { this.kpSendRecordToWriteTab(rec); return; }
        await this.kpWriteRecordToTag(rec, `Key-Sealed Data Card (Priv -> Pub, ${this.kp.privParsed.algLabel})`);
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async kpWriteEncryptedCard(toWriteTab = false) {
      if (!this.kp.pubParsed) await this.kpParsePublicInput();
      const pubObj = this.kp.pubParsed || (this.kp.privParsed ? { alg: this.kp.privParsed.alg, algLabel: this.kp.privParsed.algLabel, publicBytes: this.kp.privParsed.publicBytes, label: this.kp.privParsed.label } : null);
      if (!pubObj) { this.notify('Load or read a Public Key first to encrypt', 'err'); return; }
      if (!this.kp.messageText) { this.notify('Enter a message to encrypt', 'err'); return; }
      try {
        const rec = await buildEncryptedDataCardRecord({
          alg: pubObj.alg,
          publicBytes: pubObj.publicBytes,
          message: this.kp.messageText,
          label: this.kp.label.trim() || pubObj.label || '',
        });
        if (toWriteTab) { this.kpSendRecordToWriteTab(rec); return; }
        await this.kpWriteRecordToTag(rec, `Encrypted Data Card (Pub -> Priv, ${pubObj.algLabel})`);
      } catch (e) { this.notify(e.message, 'err'); }
    },
    async kpOpenFromReadRecord(r) {
      const dec = r && (r.f532_crypto || r.cryptoCardDecoded);
      if (!dec) return;
      this.tab = 'labs';
      this.labsOpen['lab27'] = true;
      await this._kpIngestDetectedCard(dec, this.lastTag ? this.lastTag.uid : '');
    },
    async _kpIngestDetectedCard(decoded, uid = '') {
      const cardInfo = {
        uid,
        cardType: decoded.cardType,
        cardTypeLabel: decoded.cardTypeLabel,
        alg: decoded.alg,
        algLabel: decoded.algLabel,
        keyIdHex: decoded.keyIdHex,
        passwordProtected: decoded.passwordProtected,
        label: decoded.label,
        decoded,
      };
      this.kp.lastDetectedCard = cardInfo;

      if (decoded.cardType === 'private_key') {
        const unlocked = await this._kpUnlockIfNeeded(decoded, uid);
        if (!unlocked) {
          this.notify('Private Key card detected (locked — password cancelled)', 'info');
          return null;
        }
        this.kp.privParsed = unlocked;
        this.kp.slotA = { ...cardInfo, keyObj: unlocked };
        this.notify(`Detected Private Key Card (${unlocked.algLabel}, Key ${unlocked.keyIdHex.slice(0, 8)})`);
        // Auto-resolve if counterpart already in slotB or pubParsed
        if (this.kp.slotB && this.kp.slotB.cardType === 'encrypted_data') {
          const dec = await decryptEncryptedDataCardRecord(this.kp.slotB.decoded, unlocked);
          if (dec.decrypted) this.kp.messageText = dec.message;
          this.kp.matchResult = { ok: dec.decrypted, title: dec.decrypted ? 'ENCRYPTED CARD DECRYPTED' : 'DECRYPTION FAILED', detail: dec.reason, message: dec.message, mode: 'sequential', keyIdHex: dec.keyIdHex, algLabel: unlocked.algLabel, uids: [uid, this.kp.slotB.uid].filter(Boolean), ts: new Date().toISOString() };
        } else if (this.kp.slotB && this.kp.slotB.cardType === 'public_key') {
          const m = await verifyKeypairMatch(unlocked, this.kp.slotB.keyObj);
          this.kp.matchResult = { ok: m.matched, title: m.matched ? 'MATCHING KEYPAIR VERIFIED' : 'KEYPAIR MISMATCH', detail: `${m.reason} (${m.proofMethod || ''})`, message: '', mode: 'sequential', keyIdHex: m.keyIdHex, algLabel: m.algLabel, uids: [uid, this.kp.slotB.uid].filter(Boolean), ts: new Date().toISOString() };
        }
        return { ...cardInfo, keyObj: unlocked };
      }

      if (decoded.cardType === 'public_key') {
        const pubObj = parsePublicKeyCardRecord(decoded);
        this.kp.pubParsed = pubObj;
        this.kp.pubInput = formatPublicKeySsh(pubObj.alg, pubObj.publicBytes, pubObj.label);
        this.kp.slotB = { ...cardInfo, keyObj: pubObj };
        this.notify(`Detected Public Key Card (${pubObj.algLabel}, Key ${pubObj.keyIdHex.slice(0, 8)})`);
        if (this.kp.slotA && this.kp.slotA.cardType === 'signed_data') {
          const v = await verifySignedDataCardRecord(this.kp.slotA.decoded, pubObj);
          this.kp.messageText = v.message;
          this.kp.matchResult = { ok: v.valid, title: v.valid ? 'SIGNED DATA VERIFIED' : 'SIGNATURE INVALID', detail: v.reason, message: v.message, mode: 'sequential', keyIdHex: v.keyIdHex, algLabel: pubObj.algLabel, uids: [this.kp.slotA.uid, uid].filter(Boolean), ts: new Date().toISOString() };
        } else if (this.kp.slotA && this.kp.slotA.cardType === 'key_sealed_data') {
          const o = await openKeySealedCardRecord(this.kp.slotA.decoded, pubObj);
          if (o.decrypted) this.kp.messageText = o.message;
          this.kp.matchResult = { ok: o.valid && o.decrypted, title: (o.valid && o.decrypted) ? 'KEY-SEALED CARD DECODED & VERIFIED' : 'SEAL VERIFICATION FAILED', detail: o.reason, message: o.message, mode: 'sequential', keyIdHex: o.keyIdHex, algLabel: pubObj.algLabel, uids: [this.kp.slotA.uid, uid].filter(Boolean), ts: new Date().toISOString() };
        } else if (this.kp.slotA && this.kp.slotA.cardType === 'private_key' && this.kp.slotA.keyObj) {
          const m = await verifyKeypairMatch(this.kp.slotA.keyObj, pubObj);
          this.kp.matchResult = { ok: m.matched, title: m.matched ? 'MATCHING KEYPAIR VERIFIED' : 'KEYPAIR MISMATCH', detail: `${m.reason} (${m.proofMethod || ''})`, message: '', mode: 'sequential', keyIdHex: m.keyIdHex, algLabel: m.algLabel, uids: [this.kp.slotA.uid, uid].filter(Boolean), ts: new Date().toISOString() };
        }
        return { ...cardInfo, keyObj: pubObj };
      }

      if (decoded.cardType === 'signed_data') {
        this.kp.slotA = cardInfo;
        const pubObj = (this.kp.slotB && this.kp.slotB.keyObj) || this.kp.pubParsed;
        if (pubObj) {
          const v = await verifySignedDataCardRecord(decoded, pubObj);
          this.kp.messageText = v.message;
          this.kp.matchResult = { ok: v.valid, title: v.valid ? 'SIGNED DATA VERIFIED' : 'SIGNATURE INVALID', detail: v.reason, message: v.message, mode: 'sequential', keyIdHex: v.keyIdHex, algLabel: decoded.algLabel, uids: [uid, this.kp.slotB ? this.kp.slotB.uid : ''].filter(Boolean), ts: new Date().toISOString() };
          this.notify(v.valid ? 'Signed Data Card VERIFIED!' : `Signed Data Card: ${v.reason}`, v.valid ? 'ok' : 'err');
        } else {
          const sigLen = ((decoded.data[0] << 8) | decoded.data[1]) >>> 0;
          this.kp.messageText = new TextDecoder().decode(decoded.data.slice(2 + sigLen));
          this.notify(`Detected Signed Data Card (Key ${decoded.keyIdHex.slice(0, 8)}) — scan matching Public Key card to verify`, 'info');
        }
        return cardInfo;
      }

      if (decoded.cardType === 'key_sealed_data') {
        this.kp.slotA = cardInfo;
        const pubObj = (this.kp.slotB && this.kp.slotB.keyObj) || this.kp.pubParsed;
        if (pubObj) {
          const o = await openKeySealedCardRecord(decoded, pubObj);
          if (o.decrypted) this.kp.messageText = o.message;
          this.kp.matchResult = { ok: o.valid && o.decrypted, title: (o.valid && o.decrypted) ? 'KEY-SEALED CARD DECODED & VERIFIED' : 'SEAL VERIFICATION FAILED', detail: o.reason, message: o.message, mode: 'sequential', keyIdHex: o.keyIdHex, algLabel: decoded.algLabel, uids: [uid, this.kp.slotB ? this.kp.slotB.uid : ''].filter(Boolean), ts: new Date().toISOString() };
          this.notify(o.valid && o.decrypted ? 'Key-Sealed Card decoded & verified!' : o.reason, o.valid && o.decrypted ? 'ok' : 'err');
        } else {
          this.notify(`Detected Key-Sealed Data Card (Key ${decoded.keyIdHex.slice(0, 8)}) — scan matching Public Key card to decode`, 'info');
        }
        return cardInfo;
      }

      if (decoded.cardType === 'encrypted_data') {
        this.kp.slotB = cardInfo;
        const privObj = (this.kp.slotA && this.kp.slotA.keyObj) || this.kp.privParsed;
        if (privObj) {
          const dec = await decryptEncryptedDataCardRecord(decoded, privObj);
          if (dec.decrypted) this.kp.messageText = dec.message;
          this.kp.matchResult = { ok: dec.decrypted, title: dec.decrypted ? 'ENCRYPTED CARD DECRYPTED' : 'DECRYPTION FAILED', detail: dec.reason, message: dec.message, mode: 'sequential', keyIdHex: dec.keyIdHex, algLabel: decoded.algLabel, uids: [this.kp.slotA ? this.kp.slotA.uid : '', uid].filter(Boolean), ts: new Date().toISOString() };
          this.notify(dec.decrypted ? 'Encrypted Card decrypted with Private Key!' : dec.reason, dec.decrypted ? 'ok' : 'err');
        } else {
          this.notify(`Detected Encrypted Data Card (Key ${decoded.keyIdHex.slice(0, 8)}) — scan matching Private Key card to decrypt`, 'info');
        }
        return cardInfo;
      }
      return cardInfo;
    },
    async kpReadCryptoCard() {
      if (!this.connected) { this.notify('Connect PN532 first', 'err'); return; }
      await this._stopEmuIfRunning();
      this.busy = true;
      try {
        const tag = await tags.readTag({ passwordHex: this.readPassword, timeoutMs: 5000, resetRf: true });
        const found = extractF532CryptoRecordsFromTag(tag);
        if (!found.length) {
          this.notify(`Tag ${tag.uid} has no Field532 Crypto (field532:crypto) record`, 'info');
          return;
        }
        await this._kpIngestDetectedCard(found[0].decoded, tag.uid);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.busy = false; }
    },
    kpResetSlots() {
      this.kp.slotA = null;
      this.kp.slotB = null;
      this.kp.matchResult = null;
      this.kp.scanStatus = this.kp.webhookArmed ? 'Armed · Waiting' : 'Idle';
    },
    async _kpEvaluatePair(itemA, itemB, mode) {
      const pair = [itemA, itemB].filter(Boolean);
      if (pair.length < 2) return null;
      const byType = (t) => pair.find((x) => x.cardType === t);
      const uids = pair.map((x) => x.uid).filter(Boolean);

      if (this.kp.matchMode === 'keypair') {
        const priv = byType('private_key');
        const pub = byType('public_key');
        if (!priv || !pub) return null;
        const privObj = priv.keyObj || await this._kpUnlockIfNeeded(priv.decoded, priv.uid);
        if (!privObj) return { ok: false, title: 'LOCKED PRIVATE KEY', detail: 'Password required to prove cryptographic match', event: 'keypair_match', mode, keyIdHex: priv.keyIdHex, algLabel: priv.algLabel, uids, ts: new Date().toISOString() };
        const pubObj = pub.keyObj || parsePublicKeyCardRecord(pub.decoded);
        const m = await verifyKeypairMatch(privObj, pubObj);
        return { ok: m.matched, title: m.matched ? 'MATCHING KEYPAIR VERIFIED' : 'KEYPAIR MISMATCH', detail: `${m.reason} (${m.proofMethod || ''})`, message: '', event: 'keypair_match', mode, keyIdHex: m.keyIdHex, algLabel: m.algLabel, uids, ts: new Date().toISOString() };
      }
      if (this.kp.matchMode === 'signed_pub') {
        const sig = byType('signed_data');
        const pub = byType('public_key');
        if (!sig || !pub) return null;
        const pubObj = pub.keyObj || parsePublicKeyCardRecord(pub.decoded);
        const v = await verifySignedDataCardRecord(sig.decoded, pubObj);
        if (v.message) this.kp.messageText = v.message;
        return { ok: v.valid, title: v.valid ? 'SIGNED CARD VERIFIED' : 'SIGNATURE INVALID', detail: v.reason, message: v.message, event: 'signature_verified', mode, keyIdHex: v.keyIdHex, algLabel: sig.algLabel, uids, ts: new Date().toISOString() };
      }
      if (this.kp.matchMode === 'sealed_pub') {
        const sealed = byType('key_sealed_data');
        const pub = byType('public_key');
        if (!sealed || !pub) return null;
        const pubObj = pub.keyObj || parsePublicKeyCardRecord(pub.decoded);
        const o = await openKeySealedCardRecord(sealed.decoded, pubObj);
        if (o.decrypted) this.kp.messageText = o.message;
        return { ok: o.valid && o.decrypted, title: (o.valid && o.decrypted) ? 'PRIVATE-SEALED CARD VERIFIED & DECODED' : 'SEAL VERIFICATION FAILED', detail: o.reason, message: o.message, event: 'private_sig_match', mode, keyIdHex: o.keyIdHex, algLabel: sealed.algLabel, uids, ts: new Date().toISOString() };
      }
      if (this.kp.matchMode === 'encrypted_priv') {
        const enc = byType('encrypted_data');
        const priv = byType('private_key');
        if (!enc || !priv) return null;
        const privObj = priv.keyObj || await this._kpUnlockIfNeeded(priv.decoded, priv.uid);
        if (!privObj) return { ok: false, title: 'LOCKED PRIVATE KEY', detail: 'Password required to decrypt', event: 'encrypted_decrypt', mode, keyIdHex: enc.keyIdHex, algLabel: enc.algLabel, uids, ts: new Date().toISOString() };
        const dec = await decryptEncryptedDataCardRecord(enc.decoded, privObj);
        if (dec.decrypted) this.kp.messageText = dec.message;
        return { ok: dec.decrypted, title: dec.decrypted ? 'ENCRYPTED CARD DECRYPTED' : 'DECRYPTION FAILED', detail: dec.reason, message: dec.message, event: 'encrypted_decrypt', mode, keyIdHex: dec.keyIdHex, algLabel: enc.algLabel, uids, ts: new Date().toISOString() };
      }
      return null;
    },
    _kpFireWebhook(res) {
      const url = (this.kp.webhookUrl || this.presenceWebhook || '').trim();
      if (!url) return;
      fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          event: res.event || 'keypair_match',
          mode: res.mode,
          verified: res.ok,
          key_id: res.keyIdHex,
          algorithm: res.algLabel,
          uids: res.uids,
          ts: res.ts,
        }),
      }).catch(() => {});
    },
    async _kpRunScanLoop({ continuousArmed = false } = {}) {
      if (!this.connected) { this.notify('Connect PN532 first', 'err'); return; }
      this.autoRead = false;
      await this._stopAllBackgroundLoops();
      this.kp.scanAbort = false;
      this.kp.scanning = !continuousArmed;
      this.kp.webhookArmed = continuousArmed;
      this.kp.webhookState = continuousArmed ? 'running' : 'idle';
      this.kp.scanStatus = continuousArmed ? 'Armed · Watching coil...' : 'Scanning for matching cards...';
      let lowered = false;
      let ticks = 0;
      let lastSeenKey = '';
      const readCryptoOnTarget = async (t) => {
        const uidCompact = fmtHex(t.uid).replace(/\s+/g, '');
        const tag = await tags.readTag({
          passwordHex: this.readPassword,
          timeoutMs: 1200,
          resetRf: true,
          targetUidCompact: uidCompact,
        });
        const recs = extractF532CryptoRecordsFromTag(tag);
        if (!recs.length) return null;
        const d = recs[0].decoded;
        return {
          uid: tag.uid,
          uidCompact,
          cardType: d.cardType,
          cardTypeLabel: d.cardTypeLabel,
          alg: d.alg,
          algLabel: d.algLabel,
          keyIdHex: d.keyIdHex,
          passwordProtected: d.passwordProtected,
          label: d.label,
          decoded: d,
        };
      };
      const prevRetries = Number.isInteger(driver.passiveActivationRetries) ? driver.passiveActivationRetries : 0x20;
      try {
        while (!this.kp.scanAbort && this.connected && (this.kp.scanning || this.kp.webhookArmed)) {
          ticks++;
          try {
            if (lastSeenKey && ticks % 4 === 0) {
              try { await driver.setRfField(false, false, { quiet: true }); await sleep(25); } catch {}
              finally { await driver.setRfField(true, false, { quiet: true }).catch(() => {}); }
              await sleep(10);
            }
            await driver.ensurePassiveRetries(0x03, { quiet: true });
            const targets = await driver.inListPassiveTarget(2, 0x00, new Uint8Array(0), 260, { quietEmpty: true, quietTimeout: true });
            if (!targets.length) {
              lastSeenKey = '';
              if (continuousArmed && this.kp.webhookArmed) this.kp.webhookState = 'running';
            } else {
              const curKey = targets.map((x) => fmtHex(x.uid).replace(/\s+/g, '')).sort().join(',');
              if (curKey !== lastSeenKey) {
                lastSeenKey = curKey;
                if (targets.length >= 2) {
                  // Simultaneous 2-card stack! Read both cards via UID-targeted selection
                  this.kp.scanStatus = '2 cards detected — reading both...';
                  const c1 = await readCryptoOnTarget(targets[0]).catch(() => null);
                  const c2 = await readCryptoOnTarget(targets[1]).catch(() => null);
                  if (c1) this.kp.slotA = c1;
                  if (c2) this.kp.slotB = c2;
                  if (c1 && c2) {
                    const res = await this._kpEvaluatePair(c1, c2, 'simultaneous');
                    if (res) {
                      this.kp.matchResult = res;
                      if (res.ok) {
                        if (this.presenceAudio) playTone(1180, 140, 0.12);
                        const now = Date.now();
                        if (continuousArmed && (now - this.kp.webhookLastTriggerTs > 3000)) {
                          this.kp.webhookLastTriggerTs = now;
                          this.kp.webhookState = 'triggered';
                          this._kpFireWebhook(res);
                        }
                        this.notify(`${res.title} (Simultaneous 2-Card Stack)`);
                        if (!continuousArmed) break;
                      } else {
                        this.notify(`${res.title}: ${res.detail}`, 'err');
                      }
                    }
                  }
                } else if (!this.kp.requireSimultaneous) {
                  // Single card tapped — ingest sequentially into Slot A or Slot B
                  const c = await readCryptoOnTarget(targets[0]).catch(() => null);
                  if (c) {
                    const roleA = ['private_key', 'signed_data', 'key_sealed_data'].includes(c.cardType);
                    if (roleA) this.kp.slotA = c;
                    else this.kp.slotB = c;
                    this.kp.lastDetectedCard = c;
                    this.kp.scanStatus = `Captured ${c.cardTypeLabel} (${c.keyIdHex.slice(0, 8)}) — waiting for counterpart...`;
                    if (this.kp.slotA && this.kp.slotB) {
                      const res = await this._kpEvaluatePair(this.kp.slotA, this.kp.slotB, 'sequential');
                      if (res) {
                        this.kp.matchResult = res;
                        if (res.ok) {
                          if (this.presenceAudio) playTone(1180, 140, 0.12);
                          const now = Date.now();
                          if (continuousArmed && (now - this.kp.webhookLastTriggerTs > 3000)) {
                            this.kp.webhookLastTriggerTs = now;
                            this.kp.webhookState = 'triggered';
                            this._kpFireWebhook(res);
                          }
                          this.notify(`${res.title} (Sequential 2-Card Match)`);
                          if (!continuousArmed) break;
                          // Reset slots after armed sequential fire so next pair starts fresh
                          this.kp.slotA = null;
                          this.kp.slotB = null;
                        } else {
                          this.notify(`${res.title}: ${res.detail}`, 'err');
                        }
                      }
                    }
                  }
                }
              }
            }
          } catch {}
          await sleep(160);
        }
      } finally {
        await driver.ensurePassiveRetries(prevRetries, { quiet: true }).catch(() => {});
        this.kp.scanning = false;
        this.kp.webhookArmed = false;
        this.kp.webhookState = 'idle';
        this.kp.scanStatus = this.kp.matchResult && this.kp.matchResult.ok ? this.kp.matchResult.title : 'Idle';
      }
    },
    async kpStartMatchScan() {
      if (this.kp.scanning) { this.kpCancelMatchScan(); return; }
      await this._kpRunScanLoop({ continuousArmed: false });
    },
    kpCancelMatchScan() {
      this.kp.scanAbort = true;
      this.kp.scanning = false;
      this.kp.scanStatus = 'Idle';
    },
    async kpToggleWebhookArm() {
      if (this.kp.webhookArmed) {
        this.kp.scanAbort = true;
        this.kp.webhookArmed = false;
        this.kp.webhookState = 'idle';
        this.kp.scanStatus = 'Idle';
        this.notify('Keypair Lab webhook disarmed', 'info');
        return;
      }
      await this._kpRunScanLoop({ continuousArmed: true });
    },

    // =========================================================================
    // HOOKS PAGE (TAG UID -> GET {tag_data} / POST FULL TAG JSON WEBHOOKS)
    // =========================================================================
    loadHooks() {
      try {
        const raw = localStorage.getItem('field532_tag_hooks_v1');
        if (raw) {
          this.hooks.entries = parseHooksConfig(raw);
        }
      } catch {
        this.hooks.entries = [];
      }
    },
    saveHooks() {
      try {
        localStorage.setItem('field532_tag_hooks_v1', serializeHooksConfig(this.hooks.entries));
      } catch {}
    },
    sortedHooks() {
      const q = (this.hooks.filterText || '').trim().toLowerCase();
      const filtered = q
        ? this.hooks.entries.filter((h) =>
          (h.url || '').toLowerCase().includes(q) ||
          (h.uid || '').toLowerCase().includes(q) ||
          (h.label || '').toLowerCase().includes(q) ||
          (h.method || '').toLowerCase().includes(q))
        : this.hooks.entries;
      return sortTagHooks(filtered, this.hooks.sortBy, this.hooks.sortDir);
    },
    setHookSort(col) {
      if (this.hooks.sortBy === col) {
        this.hooks.sortDir = this.hooks.sortDir === 'asc' ? 'desc' : 'asc';
      } else {
        this.hooks.sortBy = col;
        this.hooks.sortDir = 'asc';
      }
    },
    addHook() {
      const uid = normalizeHookUid(this.hooks.draftUid);
      const url = (this.hooks.draftUrl || '').trim();
      if (!uid) { this.notify('Enter a Tag UID (or tap a tag, or use * for any tag)', 'err'); return; }
      if (!url) { this.notify('Enter a Webhook URL', 'err'); return; }
      const entry = {
        id: `hk_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
        uid,
        label: (this.hooks.draftLabel || '').trim(),
        method: this.hooks.draftMethod === 'GET' ? 'GET' : 'POST',
        url,
        enabled: true,
        lastFiredAt: '',
        lastStatus: '',
      };
      this.hooks.entries = [...this.hooks.entries, entry];
      this.saveHooks();
      this.hooks.draftUid = '';
      this.hooks.draftLabel = '';
      this.hooks.draftUrl = '';
      this.notify(`Added ${entry.method} hook for UID ${entry.uid}`);
    },
    removeHook(id) {
      this.hooks.entries = this.hooks.entries.filter((h) => h.id !== id);
      this.saveHooks();
    },
    toggleHookRow(h) {
      h.enabled = !h.enabled;
      this.saveHooks();
    },
    clearAllHooks() {
      if (!this.hooks.entries.length) return;
      this.hooks.entries = [];
      this.saveHooks();
      this.notify('Cleared all hooks', 'info');
    },
    exportHooksFile() {
      const json = serializeHooksConfig(this.hooks.entries);
      this.downloadText(json, 'field532-hooks.json', 'application/json');
      this.notify(`Exported ${this.hooks.entries.length} hook(s) to field532-hooks.json`);
    },
    importHooksFile(ev) {
      const f = ev.target.files[0];
      if (!f) return;
      const rd = new FileReader();
      rd.onload = () => {
        try {
          const imported = parseHooksConfig(String(rd.result || ''));
          this.hooks.entries = imported;
          this.saveHooks();
          this.notify(`Loaded ${imported.length} hook(s) from ${f.name}`);
        } catch (e) {
          this.notify(e.message, 'err');
        }
      };
      rd.readAsText(f);
      ev.target.value = '';
    },
    async readTagForNewHook() {
      if (!this.connected) { this.notify('Connect PN532 first', 'err'); return; }
      if (this.hooks.readingTag) return;
      const wasActive = this.hooks.active;
      if (wasActive) {
        this.hooks.active = false;
        this.hooks.watchState = 'idle';
        await sleep(200);
      }
      this.hooks.readingTag = true;
      this.busy = true;
      try {
        const targets = await tags.pollForTarget(6000, { multiProtocol: true, maxTg: 1 });
        if (!targets.length) {
          this.notify('Timed out waiting for tag (6s) — place tag on reader and try again', 'info');
          return;
        }
        const uidCompact = fmtHex(targets[0].uid).replace(/\s+/g, '');
        this.hooks.draftUid = uidCompact;
        this.notify(`Captured UID ${uidCompact} for new hook`);
      } catch (e) {
        this.notify(e.message, 'err');
      } finally {
        this.hooks.readingTag = false;
        this.busy = false;
      }
    },
    async fireSingleHook(hook, tagData) {
      const ts = new Date().toLocaleTimeString();
      try {
        const req = buildTagHookRequest(hook, tagData);
        const resp = await fetch(req.url, req.options);
        hook.lastFiredAt = ts;
        hook.lastStatus = `HTTP ${resp.status}`;
        this.hooks.recentLog = [
          { ts, method: hook.method, uid: tagData.uid_compact || tagData.uid || hook.uid, url: hook.url, status: `HTTP ${resp.status}`, ok: resp.ok },
          ...this.hooks.recentLog.slice(0, 19),
        ];
        return resp.ok;
      } catch (e) {
        hook.lastFiredAt = ts;
        hook.lastStatus = 'Sent / CORS';
        this.hooks.recentLog = [
          { ts, method: hook.method, uid: tagData.uid_compact || tagData.uid || hook.uid, url: hook.url, status: e.message || 'Network/CORS', ok: false },
          ...this.hooks.recentLog.slice(0, 19),
        ];
        return false;
      }
    },
    async testHook(hook) {
      const sampleTag = this.lastTag || {
        uid: hook.uid === '*' ? '04 11 22 33 44 55 66' : hook.uid,
        uid_compact: hook.uid === '*' ? '04112233445566' : hook.uid,
        chip: 'NTAG215',
        protocol: 'ISO14443-A',
        records: [],
        test: true,
        ts: new Date().toISOString(),
      };
      await this.fireSingleHook(hook, sampleTag);
      this.notify(`Test-fired ${hook.method} hook -> ${hook.url} (${hook.lastStatus})`, 'info');
    },
    async toggleHooksActive() {
      if (this.hooks.active) {
        this.hooks.active = false;
        this.hooks.watchState = 'idle';
        this.notify('All Tag Webhooks deactivated', 'info');
        return;
      }
      if (!this.connected) { this.notify('Connect PN532 first', 'err'); return; }
      const enabledCount = this.hooks.entries.filter((h) => h.enabled !== false).length;
      if (!enabledCount) { this.notify('Add or enable at least one hook before activating', 'err'); return; }

      this.autoRead = false;
      await this._stopAllBackgroundLoops();
      this.hooks.active = true;
      this.hooks.watchState = 'running';
      this.notify(`Activated ${enabledCount} Tag Webhook(s) — listening for taps`, 'info');

      let ticks = 0;
      let lastPresentUid = '';
      const lastFiredByUid = new Map();
      const prevRetries = Number.isInteger(driver.passiveActivationRetries) ? driver.passiveActivationRetries : 0x20;
      try {
        while (this.hooks.active && this.connected) {
          ticks++;
          try {
            if (lastPresentUid && ticks % 4 === 0) {
              try { await driver.setRfField(false, false, { quiet: true }); await sleep(25); } catch {}
              finally { await driver.setRfField(true, false, { quiet: true }).catch(() => {}); }
              await sleep(10);
            }
            await driver.ensurePassiveRetries(lastPresentUid ? 0x03 : 0x01, { quiet: true });
            const targets = await driver.inListPassiveTarget(lastPresentUid ? 2 : 1, 0x00, new Uint8Array(0), 220, {
              quietEmpty: true,
              quietTimeout: true,
            });
            if (!targets.length) {
              lastPresentUid = '';
              if (this.hooks.active) this.hooks.watchState = 'running';
            } else {
              for (const t of targets) {
                const uidCompact = fmtHex(t.uid).replace(/\s+/g, '').toUpperCase();
                const matches = this.hooks.entries.filter((h) => h.enabled !== false && (h.uid === '*' || h.uid === uidCompact));
                if (!matches.length) continue;
                const now = Date.now();
                const prevTs = lastFiredByUid.get(uidCompact) || 0;
                if (uidCompact === lastPresentUid || (now - prevTs) < 3000) continue;

                // Read complete tag JSON for matching UID!
                const fullTag = await tags.readTag({
                  passwordHex: this.readPassword,
                  ulcKeyHex: (this.ulcForm.activeForReadWrite && this.ulcForm.mode !== 'ulaes') ? this.ulcForm.keyHex : '',
                  customKeys: this.customKeys,
                  preselectedTargets: [t],
                });
                if (fullTag) {
                  this._activateReadTag(fullTag);
                  lastPresentUid = uidCompact;
                  lastFiredByUid.set(uidCompact, Date.now());
                  this.hooks.watchState = 'triggered';
                  if (this.presenceAudio) playTone(1040, 110, 0.1);
                  for (const h of matches) {
                    this.fireSingleHook(h, fullTag);
                  }
                  this.notify(`Triggered ${matches.length} hook(s) for ${fullTag.chip} (${uidCompact})`);
                }
              }
            }
          } catch {}
          await sleep(lastPresentUid ? 90 : 40);
        }
      } finally {
        await driver.ensurePassiveRetries(prevRetries, { quiet: true }).catch(() => {});
        this.hooks.active = false;
        this.hooks.watchState = 'idle';
      }
    },
    async runRhythmBeacon() {
      if (this.rhythmRunning) { this.rhythmRunning = false; return; }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.rhythmRunning = true;
      try {
        const r = await transmitRhythmBeacon(driver, this.rhythmSelected, { unitMs: 90, cycles: 2, shouldStop: () => !this.rhythmRunning });
        this.notify(`Harmonic Beacon "${r.pattern}" done (${r.pulses} carrier pulses)`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.rhythmRunning = false; this.rfFieldOn = driver.rfFieldOn; }
    },
    fmPacketPreview() {
      if (this.fmTxMode === 'morse') return `Morse: ${encodeMorse(this.fmTxText)}`;
      const pkt = buildRadioPacket(this.fmTxText);
      return `Packet (${pkt.frame.length}B, CRC-8=0x${pkt.crc.toString(16).toUpperCase().padStart(2, '0')}): ${pkt.frameHex}`;
    },
    async runFmTx() {
      if (this.fmRunning) { this.fmRunning = false; return; }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.fmRunning = true;
      const bandObj = this.fmBands.find((b) => b.id === this.fmBand) || this.fmBands[0];
      try {
        if (this.fmTxMode === 'morse') {
          const r = await transmitOokMorse(driver, this.fmTxText, { dotMs: this.fmBitMs, shouldStop: () => !this.fmRunning });
          this.fmTxInfo = `TX Morse on ${bandObj.mhz}: "${r.text}" (${r.morse})`;
        } else {
          const r = await transmitHarmonicPacket(driver, this.fmTxText, { bitMs: this.fmBitMs, shouldStop: () => !this.fmRunning });
          this.fmTxInfo = `TX Packet on ${bandObj.mhz}: ${r.frame.length}B @ ~${r.baud} bps (CRC-8 0x${r.crc.toString(16).toUpperCase().padStart(2, '0')})`;
        }
        this.notify(`Harmonic ${this.fmTxMode.toUpperCase()} transmission finished`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally {
        this.fmRunning = false;
        await driver.setRfField(true).catch(() => {});
        this.rfFieldOn = driver.rfFieldOn;
      }
    },
    async runFmRx() {
      if (this.fmRxRunning) { this.fmRxRunning = false; return; }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.fmRxRunning = true;
      this.fmRxResult = null;
      try {
        const r = await receiveHarmonicData(driver, {
          mode: this.fmRxMode, bitMs: this.fmBitMs, listenMs: 4500, shouldStop: () => !this.fmRxRunning,
        });
        this.fmRxResult = r;
        if (r.mode === 'packet' && r.found) {
          this.notify(`Decoded Radio Packet (${r.crcValid ? 'CRC-8 VALID' : 'CRC MISMATCH'}): "${r.text}"`, r.crcValid ? 'ok' : 'err');
        } else if (r.mode === 'morse' && r.text) {
          this.notify(`Decoded Morse RX: "${r.text}"`);
        } else {
          this.notify('Listen window finished - no complete frame/morse locked', 'info');
        }
      } catch (e) { this.notify(e.message, 'err'); }
      finally {
        this.fmRxRunning = false;
        this.rfFieldOn = driver.rfFieldOn;
      }
    },

    // ==================== 2-UNIT PN532-TO-PN532 LINK ====================
    async pickP2pFile(ev) {
      const fileList = Array.from(ev.target.files || []);
      if (!fileList.length) return;
      const totalSize = fileList.reduce((acc, f) => acc + f.size, 0);
      if (totalSize > 256 * 1024) {
        this.notify('Total payload >256 KB is slow over 13.56 MHz NFC-DEP; <64 KB recommended', 'info');
      }
      const readFileBytes = (f) => new Promise((resolve, reject) => {
        const rd = new FileReader();
        rd.onload = () => resolve({ filename: f.name, mime: f.type || 'application/octet-stream', bytes: new Uint8Array(rd.result) });
        rd.onerror = () => reject(new Error(`Failed to read ${f.name}`));
        rd.readAsArrayBuffer(f);
      });
      try {
        if (fileList.length === 1) {
          const one = await readFileBytes(fileList[0]);
          this.p2pSelectedFile = { name: one.filename, mime: one.mime, bytes: one.bytes, fileCount: 1 };
          this.p2pStatus = `Ready to send: ${one.filename} (${one.bytes.length} bytes)`;
        } else {
          const all = await Promise.all(fileList.map(readFileBytes));
          const packed = packFileBundle(all);
          this.p2pSelectedFile = { name: packed.filename, mime: packed.mime, bytes: packed.bytes, fileCount: all.length };
          this.p2pStatus = `Ready to send multi-file bundle: ${all.length} files (${packed.bytes.length} bytes, per-file SHA-256 verified)`;
        }
      } catch (e) { this.notify(e.message, 'err'); }
      ev.target.value = '';
    },
    downloadP2pBundleFile(bf) {
      if (!bf || !bf.bytes) return;
      this.downloadBlob(bf.bytes, bf.filename || 'file.bin', bf.mime || 'application/octet-stream');
    },
    abortP2p() {
      this.p2pAbort = true;
      driver.sendAck().catch(() => {});
    },
    async runP2pSendFile() {
      if (!this.p2pSelectedFile) { this.notify('Pick one or more files to send first', 'err'); return; }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.p2pRunning = true;
      this.p2pAbort = false;
      this.p2pSas = null;
      this.p2pProgress = { pct: 0, kbps: 0, chunk: 0, totalChunks: 1 };
      this.p2pStatus = `Sending ${this.p2pSelectedFile.name} over 13.56 MHz DEP…`;
      try {
        const res = await sendFileOverDep(driver, {
          filename: this.p2pSelectedFile.name,
          mime: this.p2pSelectedFile.mime,
          bytes: this.p2pSelectedFile.bytes,
          baudCode: this.p2pBaud,
          passphrase: this.p2pPassphrase,
          useEcdh: this.p2pUseEcdh,
          onSas: (sas) => { this.p2pSas = sas; },
          onProgress: (p) => { this.p2pProgress = p; },
          shouldStop: () => this.p2pAbort,
        });
        this.p2pStatus = `Sent ${res.filename} (${res.size}B, CRC32=${res.crc32}, ${res.kbps} KB/s${res.ecdh ? ', ECDH P-256 + AES-128' : (res.encrypted ? ', AES-128 PSK' : '')})`;
        this.notify(`Transfer delivered and CRC-32 verified (${res.kbps} KB/s)`);
      } catch (e) {
        this.p2pStatus = `Send error: ${e.message}`;
        this.notify(e.message, 'err');
      } finally { this.p2pRunning = false; }
    },
    async runP2pReceiveFile() {
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.p2pRunning = true;
      this.p2pAbort = false;
      this.p2pReceivedFile = null;
      this.p2pSas = null;
      this.p2pProgress = { pct: 0, kbps: 0, chunk: 0, totalChunks: 1 };
      this.p2pStatus = 'Listening in NFC-DEP Target mode… Place Sender PN532 close and click Send.';
      try {
        const res = await receiveFileOverDep(driver, {
          passphrase: this.p2pPassphrase,
          onSas: (sas) => { this.p2pSas = sas; },
          onProgress: (p) => { this.p2pProgress = p; this.p2pStatus = `Receiving ${p.filename || 'file'} (${p.pct}% · ${p.kbps} KB/s)…`; },
          shouldStop: () => this.p2pAbort,
        });
        this.p2pReceivedFile = res;
        this.p2pStatus = `Received ${res.filename} (${res.size}B, CRC32=${res.crc32} VALID, ${res.kbps} KB/s${res.ecdh ? ', ECDH P-256 + AES-128' : (res.encrypted ? ', AES-128 PSK' : '')}${res.bundleFiles ? `, ${res.bundleFiles.length} bundle files SHA-256 verified` : ''})`;
        this.notify(`Received ${res.filename} (${res.size}B, CRC-32 OK)`);
      } catch (e) {
        this.p2pStatus = `Receive stopped: ${e.message}`;
        this.notify(e.message, 'err');
      } finally { this.p2pRunning = false; }
    },
    downloadP2pReceivedFile() {
      if (!this.p2pReceivedFile) return;
      this.downloadBlob(this.p2pReceivedFile.bytes, this.p2pReceivedFile.filename, this.p2pReceivedFile.mime);
    },
    async runP2pSendChat() {
      if (!this.connected || this.p2pRunning || !this.p2pChatInput.trim()) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.p2pRunning = true;
      try {
        const ts = new Date().toTimeString().slice(0, 8);
        const r = await sendChatOverDep(driver, this.p2pChatInput, { baudCode: this.p2pBaud, passphrase: this.p2pPassphrase });
        this.p2pChatLog.unshift(`${ts}  TX → ${r.sent}${r.replyText ? ('   |   RX ← ' + r.replyText) : ''}`);
        this.p2pChatInput = '';
        this.notify('Sent 13.56 MHz DEP chat message');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.p2pRunning = false; }
    },
    async runP2pListenChat() {
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.p2pRunning = true;
      try {
        const ts = new Date().toTimeString().slice(0, 8);
        const r = await receiveChatOverDep(driver, { passphrase: this.p2pPassphrase, replyText: this.p2pChatReply });
        this.p2pChatLog.unshift(`${ts}  RX ← ${r.text}${r.encrypted ? ' [AES-128]' : ''}`);
        this.notify(`Received chat: ${r.text}`);
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.p2pRunning = false; }
    },
    async runP2pBenchmark(role = 'initiator') {
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.p2pRunning = true;
      this.p2pAbort = false;
      try {
        if (role === 'target') {
          const r = await respondTwoUnitPing(driver, { count: 8, shouldStop: () => this.p2pAbort });
          this.p2pBenchResult = `Target Responder echoed ${r.echoed}/8 PING packets`;
        } else {
          const r = await benchmarkTwoUnitLink(driver, { count: 8, baudCode: this.p2pBaud });
          this.p2pBenchResult = `${r.baud}: ${r.ok}/${r.count} OK (${r.lossPct}% loss) · avg ${r.avgMs ?? '-'}ms (min ${r.minMs ?? '-'}ms, max ${r.maxMs ?? '-'}ms)`;
        }
        this.notify('2-Unit RF Link test complete');
      } catch (e) { this.notify(e.message, 'err'); }
      finally { this.p2pRunning = false; }
    },
    async toggleDockingSensor() {
      if (this.dockingRunning) { this.dockingRunning = false; this.dockingState = 'IDLE'; return; }
      if (!this.connected) return;
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.dockingRunning = true;
      this.dockingHistory = [];
      let seq = 0;
      try {
        while (this.dockingRunning && this.connected) {
          try {
            const r = await dockingPingStep(driver, { baudCode: this.p2pBaud, seq: seq++ });
            this.dockingState = r.state;
            this.dockingQuality = r.qualityPct;
            this.dockingMs = r.ms;
            this.dockingHistory.push(r.qualityPct);
            if (this.dockingHistory.length > 32) this.dockingHistory.shift();
            if (this.dockingAudio && r.docked) playTone(380 + r.qualityPct * 7, 35, 0.08);
          } catch {}
          await sleep(220);
        }
      } finally {
        this.dockingRunning = false;
        this.dockingState = 'IDLE';
      }
    },
    async toggleDockingBeacon() {
      if (this.dockingBeaconRunning) {
        this.dockingBeaconRunning = false;
        driver.sendAck().catch(() => {});
        return;
      }
      this.autoRead = false;
      await this._stopEmuIfRunning();
      this.dockingBeaconRunning = true;
      this.dockingBeaconCount = 0;
      try {
        await runDockingBeaconTarget(driver, {
          shouldStop: () => !this.dockingBeaconRunning || !this.connected,
          onPing: (c) => { this.dockingBeaconCount = c; },
        });
      } finally { this.dockingBeaconRunning = false; }
    },
  };
};
