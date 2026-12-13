// PN532 Specification Constants (NXP UM0701-02) & Shared Helpers

export const PREAMBLE = 0x00;
export const STARTCODE1 = 0x00;
export const STARTCODE2 = 0xFF;
export const POSTAMBLE = 0x00;

export const TFI_HOST_TO_PN532 = 0xD4;
export const TFI_PN532_TO_HOST = 0xD5;

export const ACK_FRAME = new Uint8Array([0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00]);
export const NACK_FRAME = new Uint8Array([0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00]);
export const WAKEUP_SEQUENCE = new Uint8Array([
  0x55, 0x55, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
]);

// Miscellaneous Commands
export const CMD_DIAGNOSE = 0x00;
export const CMD_GET_FIRMWARE_VERSION = 0x02;
export const CMD_GET_GENERAL_STATUS = 0x04;
export const CMD_READ_REGISTER = 0x06;
export const CMD_WRITE_REGISTER = 0x08;
export const CMD_READ_GPIO = 0x0C;
export const CMD_WRITE_GPIO = 0x0E;
export const CMD_SET_SERIAL_BAUD_RATE = 0x10;
export const CMD_SET_PARAMETERS = 0x12;
export const CMD_SAM_CONFIGURATION = 0x14;
export const CMD_POWER_DOWN = 0x16;

// RF Communication Commands
export const CMD_RF_CONFIGURATION = 0x32;
export const CMD_RF_REGULATION_TEST = 0x58;

// Initiator Commands
export const CMD_IN_JUMP_FOR_DEP = 0x56;
export const CMD_IN_JUMP_FOR_PSL = 0x46;
export const CMD_IN_LIST_PASSIVE_TARGET = 0x4A;
export const CMD_IN_ATR = 0x50;
export const CMD_IN_PSL = 0x4E;
export const CMD_IN_DATA_EXCHANGE = 0x40;
export const CMD_IN_COMMUNICATE_THRU = 0x42;
export const CMD_IN_DESELECT = 0x44;
export const CMD_IN_RELEASE = 0x52;
export const CMD_IN_SELECT = 0x54;
export const CMD_IN_AUTO_POLL = 0x60;

// Target / Card Emulation Commands
export const CMD_TG_INIT_AS_TARGET = 0x8C;
export const CMD_TG_SET_GENERAL_BYTES = 0x92;
export const CMD_TG_GET_DATA = 0x86;
export const CMD_TG_SET_DATA = 0x8E;
export const CMD_TG_SET_META_DATA = 0x94;
export const CMD_TG_GET_INITIATOR_COMMAND = 0x88;
export const CMD_TG_RESPONSE_TO_INITIATOR = 0x90;
export const CMD_TG_GET_TARGET_STATUS = 0x8A;

export const COMMAND_NAMES = {
  [CMD_DIAGNOSE]: 'Diagnose',
  [CMD_GET_FIRMWARE_VERSION]: 'GetFirmwareVersion',
  [CMD_GET_GENERAL_STATUS]: 'GetGeneralStatus',
  [CMD_READ_REGISTER]: 'ReadRegister',
  [CMD_WRITE_REGISTER]: 'WriteRegister',
  [CMD_READ_GPIO]: 'ReadGPIO',
  [CMD_WRITE_GPIO]: 'WriteGPIO',
  [CMD_SET_SERIAL_BAUD_RATE]: 'SetSerialBaudRate',
  [CMD_SET_PARAMETERS]: 'SetParameters',
  [CMD_SAM_CONFIGURATION]: 'SAMConfiguration',
  [CMD_POWER_DOWN]: 'PowerDown',
  [CMD_RF_CONFIGURATION]: 'RFConfiguration',
  [CMD_RF_REGULATION_TEST]: 'RFRegulationTest',
  [CMD_IN_JUMP_FOR_DEP]: 'InJumpForDEP',
  [CMD_IN_JUMP_FOR_PSL]: 'InJumpForPSL',
  [CMD_IN_LIST_PASSIVE_TARGET]: 'InListPassiveTarget',
  [CMD_IN_ATR]: 'InATR',
  [CMD_IN_PSL]: 'InPSL',
  [CMD_IN_DATA_EXCHANGE]: 'InDataExchange',
  [CMD_IN_COMMUNICATE_THRU]: 'InCommunicateThru',
  [CMD_IN_DESELECT]: 'InDeselect',
  [CMD_IN_RELEASE]: 'InRelease',
  [CMD_IN_SELECT]: 'InSelect',
  [CMD_IN_AUTO_POLL]: 'InAutoPoll',
  [CMD_TG_INIT_AS_TARGET]: 'TgInitAsTarget',
  [CMD_TG_SET_GENERAL_BYTES]: 'TgSetGeneralBytes',
  [CMD_TG_GET_DATA]: 'TgGetData',
  [CMD_TG_SET_DATA]: 'TgSetData',
  [CMD_TG_SET_META_DATA]: 'TgSetMetaData',
  [CMD_TG_GET_INITIATOR_COMMAND]: 'TgGetInitiatorCommand',
  [CMD_TG_RESPONSE_TO_INITIATOR]: 'TgResponseToInitiator',
  [CMD_TG_GET_TARGET_STATUS]: 'TgGetTargetStatus',
};

export const ERROR_CODES = {
  0x00: 'OK (No error)',
  0x01: 'Timeout (target did not answer)',
  0x02: 'CRC error detected by CIU',
  0x03: 'Parity error detected by CIU',
  0x04: 'Erroneous bit count during anti-collision/select',
  0x05: 'Framing error during MIFARE operation',
  0x06: 'Abnormal bit-collision during bit-wise anti-collision',
  0x07: 'Communication buffer size insufficient',
  0x09: 'RF Buffer overflow detected by CIU',
  0x0A: 'RF field not switched on in time by counterpart',
  0x0B: 'RF Protocol error',
  0x0D: 'Temperature error (internal sensor overheating)',
  0x0E: 'Internal buffer overflow',
  0x10: 'Invalid parameter',
  0x12: 'DEP Protocol: unsupported command',
  0x13: 'DEP / MIFARE / ISO14443-4: data format mismatch',
  0x14: 'MIFARE: Authentication error',
  0x23: 'ISO/IEC 14443-3: UID check byte is wrong',
  0x25: 'DEP Protocol: Invalid device state',
  0x26: 'Operation not allowed in this configuration',
  0x27: 'Command not acceptable in current PN532 context',
  0x29: 'Target released by its initiator',
  0x2A: 'Card ID mismatch',
  0x2B: 'Previously activated card disappeared',
  0x2C: 'NFCID3 initiator/target mismatch in DEP 212/424 kbps',
  0x2D: 'Over-current event detected',
  0x2E: 'NAD missing in DEP frame',
  0x2F: 'ISO/IEC 14443-3B / Initiator or NAD context invalid',
};

// PN532 Contactless Interface Unit (CIU 0x6301..0x633D) & 80C51 SFR Register Reference (NXP PN532 C106 §8.6.23 & UM0701-02)
export const CIU_REGISTER_DOCS = {
  0x6301: { name: 'CIU_Command', summary: 'Starts and stops CIU transceiver execution (0x00=Idle, 0x03=Transceive, 0x0E=MFAuthent, 0x0F=SoftReset).' },
  0x6302: { name: 'CIU_TxMode', summary: 'Controls TX bit rate (bits 6:4: 000=106k, 001=212k, 010=424k, 011=848k), TxCRCEn (bit 7), and modulation framing (bits 1:0: 00=ISO14443A Miller, 10=FeliCa, 11=ISO14443B NRZ).' },
  0x6303: { name: 'CIU_RxMode', summary: 'Controls RX bit rate (bits 6:4), RxCRCEn (bit 7), RxNoErr (bit 3), RxMultiple (bit 2), and RX framing (bits 1:0: 00=ISO14443A Manchester, 10=FeliCa, 11=ISO14443B BPSK).' },
  0x6304: { name: 'CIU_TxControl', summary: 'Controls antenna driver pins TX1RFEn (bit 0), TX2RFEn (bit 1), InvTx2RFOn (bit 7), and differential vs single-ended carrier drive.' },
  0x6305: { name: 'CIU_TxAuto', summary: 'Controls automatic RF field switching (AutoRFOFF bit 7, Force100ASK bit 6 for ISO 14443-A 100% ASK vs 0 for Type-B 10% ASK, AutoWakeUp bit 5, InitialRFOn bit 2).' },
  0x6306: { name: 'CIU_TxSel', summary: 'Selects internal signal sources routed to the TX1/TX2 modulation driver and MFIN/MFOUT test pins.' },
  0x6307: { name: 'CIU_Status1', summary: 'Live RF & FIFO status flags: CRCOk (bit 6), CRCReady (bit 5), IRq (bit 4), TRunning (bit 3), RFOnDet (bit 2 external 13.56 MHz carrier detector), HiAlert (bit 1), LoAlert (bit 0).' },
  0x6308: { name: 'CIU_Status2', summary: 'Transceiver state machine (bits 2:0 ModemState), MFCrypto1On (bit 3 active MIFARE Classic Crypto1 cipher), and TempSensClear (bit 7).' },
  0x6309: { name: 'CIU_FIFOData', summary: '64-byte CIU transmit/receive FIFO data port.' },
  0x630A: { name: 'CIU_FIFOLevel', summary: 'Number of bytes currently buffered in the 64-byte CIU FIFO (bits 6:0); writing bit 7=1 flushes the FIFO immediately.' },
  0x630C: { name: 'CIU_Control', summary: 'Miscellaneous CIU control: TStopNow (bit 7), TStartNow (bit 6), WrNFCIDtoFIFO (bit 5), Initiator (bit 4: 1=Initiator/Reader, 0=Target/Card), RxLastBits (bits 2:0).' },
  0x630D: { name: 'CIU_ManualRCV', summary: 'Manual receiver tuning & parity control: ParityDisable (bit 4 = 0x10 disables automatic ISO 14443-A TX/RX parity bit insertion/checking for raw 9-bit software Crypto1 frames).' },
  0x633C: { name: 'CIU_Control', summary: 'Miscellaneous CIU control: TStopNow (bit 7), TStartNow (bit 6), WrNFCIDtoFIFO (bit 5), Initiator (bit 4 = 0x10 reader mode), and RxLastBits (bits 2:0 valid bit count of last received byte).' },
  0x6314: { name: 'CIU_Mode', summary: 'General transceiver mode flags including MSBFirst CRC endianness (bit 7), TxWaitRF (bit 5), PolSIGIN (bit 3), and CRC preset selection (bits 1:0: 01=6363h Type A, 11=FFFFh Type B).' },
  0x6315: { name: 'CIU_TxASK', summary: 'Transmit ASK modulation override (Force100ASK bit 6: 1=100% ASK Modified Miller for Type A, 0=10% ASK NRZ for Type B / PicoPass / ST25TB).' },
  0x6316: { name: 'CIU_RFCfg', summary: 'Receiver gain & RF level detector sensitivity: RxGain bits 6:4 (0x00=18dB, 0x10=23dB, 0x20=18dB, 0x30=23dB, 0x40=33dB default, 0x50=38dB, 0x60=43dB, 0x70=48dB max) and RFLevelAmp bit 7.' },
  0x6317: { name: 'CIU_GsNOn', summary: 'Conductance of the antenna N-driver when the RF carrier is ON: CWGsNOn (bits 7:4) and ModGsNOn (bits 3:0).' },
  0x6318: { name: 'CIU_CWGsP', summary: 'Conductance of the antenna P-driver during unmodulated continuous-wave carrier (6-bit value 0x00..0x3F; scales 13.56 MHz TX field strength).' },
  0x6319: { name: 'CIU_ModGsP', summary: 'Conductance of the antenna P-driver during 10% ASK modulation pulses (6-bit value 0x00..0x3F; sets Type-B / FeliCa modulation index).' },
  0x631A: { name: 'CIU_TMode', summary: 'Internal CIU timer auto-start (TAuto bit 7), gating (TGated bits 6:5), auto-restart (TAutoRestart bit 4), and upper 4 bits of 12-bit TPrescaler.' },
  0x631B: { name: 'CIU_TPrescaler', summary: 'Lower 8 bits of the 12-bit internal CIU timer prescaler.' },
  0x6326: { name: 'CIU_RxThreshold', summary: 'Receiver bit-decoder thresholds: MinLevel (bits 7:4 minimum signal strength) and CollLevel (bits 2:0 bit-collision threshold).' },
  0x6327: { name: 'CIU_Demod', summary: 'Demodulator settings: AddIQ (bits 7:6 I/Q channel selection), FixIQ (bit 5), TPrescalEven (bit 4), TauRcv (bits 3:2), and TauSync (bits 1:0).' },
  0x6338: { name: 'CIU_Version', summary: 'Read-only PN532 hardware CIU silicon revision byte.' },
  0x633D: { name: 'CIU_BitFraming', summary: 'Sub-byte bit framing: StartSend (bit 7), RxAlign (bits 6:4 bit offset of first received bit), and TxLastBits (bits 2:0: 7 for short REQA 0x26 / WUPA 0x52 / Gen1a 0x40, 0 or 8 for full bytes).' },
  0xFFB0: { name: 'SFR_P3', summary: '80C51 Special Function Register Port 3 latch (P30..P35 3.3V GPIO lines).' },
  0xFFF7: { name: 'SFR_P7', summary: '80C51 Special Function Register Port 7 latch (P71/P72 3.3V GPIO lines, routed to J1-4 MISO / J1-3 SCK on NULLLAB PCBs).' },
};

export function lookupRegisterDoc(addrInput) {
  const num = typeof addrInput === 'number'
    ? addrInput
    : parseInt(String(addrInput || '').trim().replace(/^0x/i, ''), 16);
  if (!Number.isFinite(num)) return null;
  const info = CIU_REGISTER_DOCS[num & 0xFFFF];
  if (!info) return null;
  return {
    addr: num & 0xFFFF,
    addrHex: `0x${(num & 0xFFFF).toString(16).toUpperCase().padStart(4, '0')}`,
    ...info,
  };
}

export const BAUD_RATE_CODES = {
  9600: 0x00,
  19200: 0x01,
  38400: 0x02,
  57600: 0x03,
  115200: 0x04,
  230400: 0x05,
  460800: 0x06,
  921600: 0x07,
  1288000: 0x08,
};

export const HSU_TURBO_BAUD_CANDIDATES = [1288000, 921600, 460800, 230400, 115200];

export const BOARD_PROFILES = {
  nulllab_ch343p: {
    id: 'nulllab_ch343p',
    vid: '1a86',
    pid: '55d3',
    name: 'NULLLAB PN532 USB-C Module (WCH CH343P)',
    badge: 'NULLLAB · CH343P',
    bridgeChip: 'WCH CH343P (6 Mbps)',
    isNulllab: true,
    isTeyleten: false,
    supportsTurbo1288k: true,
    autoTurboOnConnect: true,
    maxRecommendedBaud: 1288000,
    turboCandidates: [1288000, 921600, 460800, 230400, 115200],
    loopbackPayloadBytes: 16,
    hardwiredHsu: false,
    hasDipSwitch: true,
    p3Routed: false,
    p7Routed: true,
    defaultGpioPin: 'P71',
    exposedGpioPins: ['P71', 'P72'],
    gpioNote: 'NULLLAB PCB (NFC_PN532 V1.0): Port 3 pins P30–P35 are unrouted (NC). Use Port 7 P71 (J1-4 MISO) and P72 (J1-3 SCK) for 3.3V GPIO in HSU mode.',
  },
  teyleten_ch340e: {
    id: 'teyleten_ch340e',
    vid: '1a86',
    pid: '7523',
    name: 'Teyleten Robot PN532 V2.0 USB-C Module (WCH CH340E)',
    badge: 'TEYLETEN V2 · CH340E',
    bridgeChip: 'WCH CH340E (12 MHz RC · Hardwired HSU)',
    isNulllab: false,
    isTeyleten: true,
    supportsTurbo1288k: false,
    autoTurboOnConnect: true,
    maxRecommendedBaud: 921600,
    turboCandidates: [921600, 460800, 230400, 115200],
    loopbackPayloadBytes: 64,
    hardwiredHsu: true,
    hasDipSwitch: false,
    p3Routed: false,
    p7Routed: false,
    defaultGpioPin: 'P32',
    exposedGpioPins: [],
    gpioNote: 'Teyleten Robot PN532 V2.0 (CH340E USB-C): I0/I1 are hardwired to HSU (0,0) with no DIP switches and no populated P3/P7 GPIO headers.',
  },
  wch_ch343: {
    id: 'wch_ch343',
    vid: '',
    pid: '',
    name: 'PN532 USB-UART (WCH CH343 / CH9102)',
    badge: 'WCH CH343',
    bridgeChip: 'WCH CH343 / CH9102',
    isNulllab: false,
    isTeyleten: false,
    supportsTurbo1288k: true,
    autoTurboOnConnect: false,
    maxRecommendedBaud: 1288000,
    turboCandidates: [1288000, 921600, 460800, 230400, 115200],
    loopbackPayloadBytes: 16,
    hardwiredHsu: false,
    hasDipSwitch: true,
    p3Routed: true,
    p7Routed: true,
    defaultGpioPin: 'P32',
    exposedGpioPins: ['P30', 'P31', 'P32', 'P33', 'P34', 'P35', 'P71', 'P72'],
    gpioNote: '',
  },
  ftdi_ft232: {
    id: 'ftdi_ft232',
    vid: '',
    pid: '',
    name: 'PN532 USB-UART (FTDI FT232 / FT231X)',
    badge: 'FTDI USB',
    bridgeChip: 'FTDI FT232 / FT231X',
    isNulllab: false,
    isTeyleten: false,
    supportsTurbo1288k: true,
    autoTurboOnConnect: false,
    maxRecommendedBaud: 1288000,
    turboCandidates: [1288000, 921600, 460800, 230400, 115200],
    loopbackPayloadBytes: 16,
    hardwiredHsu: false,
    hasDipSwitch: true,
    p3Routed: true,
    p7Routed: true,
    defaultGpioPin: 'P32',
    exposedGpioPins: ['P30', 'P31', 'P32', 'P33', 'P34', 'P35', 'P71', 'P72'],
    gpioNote: '',
  },
  silabs_cp210x: {
    id: 'silabs_cp210x',
    vid: '',
    pid: '',
    name: 'PN532 USB-UART (Silicon Labs CP210x)',
    badge: 'CP210x USB',
    bridgeChip: 'Silicon Labs CP210x',
    isNulllab: false,
    isTeyleten: false,
    supportsTurbo1288k: false,
    autoTurboOnConnect: false,
    maxRecommendedBaud: 921600,
    turboCandidates: [921600, 460800, 230400, 115200],
    loopbackPayloadBytes: 32,
    hardwiredHsu: false,
    hasDipSwitch: true,
    p3Routed: true,
    p7Routed: true,
    defaultGpioPin: 'P32',
    exposedGpioPins: ['P30', 'P31', 'P32', 'P33', 'P34', 'P35', 'P71', 'P72'],
    gpioNote: '',
  },
  wch_ch340: {
    id: 'wch_ch340',
    vid: '1a86',
    pid: '5523',
    name: 'PN532 USB-UART (WCH CH341 / External CH340)',
    badge: 'WCH CH341',
    bridgeChip: 'WCH CH341 / CH340',
    isNulllab: false,
    isTeyleten: false,
    supportsTurbo1288k: false,
    autoTurboOnConnect: false,
    maxRecommendedBaud: 921600,
    turboCandidates: [921600, 460800, 230400, 115200],
    loopbackPayloadBytes: 64,
    hardwiredHsu: false,
    hasDipSwitch: true,
    p3Routed: true,
    p7Routed: true,
    defaultGpioPin: 'P32',
    exposedGpioPins: ['P30', 'P31', 'P32', 'P33', 'P34', 'P35', 'P71', 'P72'],
    gpioNote: '',
  },
  prolific_pl2303: {
    id: 'prolific_pl2303',
    vid: '067b',
    pid: '2303',
    name: 'PN532 USB-UART (Prolific PL2303)',
    badge: 'PL2303 USB',
    bridgeChip: 'Prolific PL2303 / PL2303HX / GC',
    isNulllab: false,
    isTeyleten: false,
    supportsTurbo1288k: false,
    autoTurboOnConnect: false,
    maxRecommendedBaud: 921600,
    turboCandidates: [921600, 460800, 230400, 115200],
    loopbackPayloadBytes: 32,
    hardwiredHsu: false,
    hasDipSwitch: true,
    p3Routed: true,
    p7Routed: true,
    defaultGpioPin: 'P32',
    exposedGpioPins: ['P30', 'P31', 'P32', 'P33', 'P34', 'P35', 'P71', 'P72'],
    gpioNote: '',
  },
  acr122u_ccid: {
    id: 'acr122u_ccid',
    vid: '072f',
    pid: '2200',
    name: 'ACS ACR122U (PN532 over USB CCID)',
    badge: 'ACR122U CCID',
    bridgeChip: 'ACS CCID -> Internal PN532',
    isNulllab: false,
    isTeyleten: false,
    isCcid: true,
    supportsTurbo1288k: false,
    autoTurboOnConnect: false,
    maxRecommendedBaud: 115200,
    turboCandidates: [115200],
    loopbackPayloadBytes: 16,
    hardwiredHsu: true,
    hasDipSwitch: false,
    p3Routed: false,
    p7Routed: false,
    defaultGpioPin: 'P32',
    exposedGpioPins: [],
    gpioNote: 'ACS ACR122U encapsulates PN532 commands inside USB CCID PC_to_RDR_Escape (FF 00 00 00 <len> D4 <cmd>) frames; P3/P7 GPIO headers and UART baud switching are not exposed.',
  },
  generic: {
    id: 'generic',
    vid: '',
    pid: '',
    name: 'Generic PN532 HSU Reader',
    badge: '',
    bridgeChip: 'Generic UART',
    isNulllab: false,
    isTeyleten: false,
    supportsTurbo1288k: false,
    autoTurboOnConnect: false,
    maxRecommendedBaud: 921600,
    turboCandidates: [921600, 460800, 230400, 115200],
    loopbackPayloadBytes: 16,
    hardwiredHsu: false,
    hasDipSwitch: true,
    p3Routed: true,
    p7Routed: true,
    defaultGpioPin: 'P32',
    exposedGpioPins: ['P30', 'P31', 'P32', 'P33', 'P34', 'P35', 'P71', 'P72'],
    gpioNote: '',
  },
};

export function detectBoardProfile({ vid = '', pid = '', description = '' } = {}) {
  const normHex = (val) => {
    if (typeof val === 'number' && Number.isFinite(val)) return val.toString(16).toLowerCase().padStart(4, '0');
    const s = String(val || '').trim().toLowerCase().replace(/^0x/, '');
    return s ? s.padStart(4, '0') : '';
  };
  const v = normHex(vid);
  const p = normHex(pid);
  const desc = String(description || '').toLowerCase();

  if ((v === '1a86' && p === '55d3') || desc.includes('nulllab') || desc.includes('ch343p')) {
    return { ...BOARD_PROFILES.nulllab_ch343p, vid: v || '1a86', pid: p || '55d3' };
  }
  if (v === '1a86' && (p === '55d4' || p === '55d2')) {
    return { ...BOARD_PROFILES.wch_ch343, vid: v, pid: p };
  }
  if (desc.includes('ch343') || desc.includes('ch9102')) {
    return { ...BOARD_PROFILES.nulllab_ch343p, vid: v || '1a86', pid: p || '55d3' };
  }
  if ((v === '1a86' && p === '7523') || desc.includes('teyleten') || desc.includes('ch340e')) {
    return { ...BOARD_PROFILES.teyleten_ch340e, vid: v || '1a86', pid: p || '7523' };
  }
  if ((v === '1a86' && p === '5523') || desc.includes('ch341') || desc.includes('ch340')) {
    return { ...BOARD_PROFILES.wch_ch340, vid: v || '1a86', pid: p || '5523' };
  }
  if (v === '0403' && (p === '6001' || p === '6010' || p === '6014' || p === '6015')) {
    return { ...BOARD_PROFILES.ftdi_ft232, vid: v, pid: p };
  }
  if (v === '10c4' && (p === 'ea60' || p === 'ea70' || p === 'ea71')) {
    return { ...BOARD_PROFILES.silabs_cp210x, vid: v, pid: p };
  }
  if ((v === '067b' && (p === '2303' || p === '23a3' || p === '23c3')) || desc.includes('pl2303') || desc.includes('prolific')) {
    return { ...BOARD_PROFILES.prolific_pl2303, vid: v || '067b', pid: p || '2303' };
  }
  if ((v === '072f' && (p === '2200' || p === '2214' || p === '2224')) || desc.includes('acr122')) {
    return { ...BOARD_PROFILES.acr122u_ccid, vid: v || '072f', pid: p || '2200' };
  }
  return { ...BOARD_PROFILES.generic, vid: v, pid: p };
}

export function decodeDipSwitchI0I1(i0i1) {
  const sel0 = i0i1 & 0x01;
  const sel1 = (i0i1 >> 1) & 0x01;
  const key = `${sel0},${sel1}`;
  if (key === '0,0') return { sel0, sel1, mode: 'HSU', warning: '' };
  if (key === '1,0') return { sel0, sel1, mode: 'I2C', warning: 'SW1 is set to I2C [1, 0]; return both switches to OFF [0, 0] before power-cycling or USB HSU will not enumerate.' };
  if (key === '0,1') return { sel0, sel1, mode: 'SPI', warning: 'SW1 is set to SPI [0, 1]; return both switches to OFF [0, 0] before power-cycling or USB HSU will not enumerate.' };
  return { sel0, sel1, mode: 'RSVD [1,1]', warning: 'SW1 has both switches ON [1, 1]; return both to OFF [0, 0] before power-cycling.' };
}

// MIFARE / NTAG commands
export const MIFARE_CMD_AUTH_A = 0x60;
export const MIFARE_CMD_AUTH_B = 0x61;
export const MIFARE_CMD_READ = 0x30;
export const MIFARE_CMD_WRITE_16 = 0xA0;
export const MIFARE_CMD_UL_WRITE = 0xA2;
export const NTAG_CMD_GET_VERSION = 0x60;
export const NTAG_CMD_FAST_READ = 0x3A;
export const NTAG_CMD_PWD_AUTH = 0x1B;
export const NTAG_CMD_READ_CNT = 0x39;
export const NTAG_CMD_READ_SIG = 0x3C;

export const DEFAULT_MIFARE_KEYS = [
  'FFFFFFFFFFFF',
  'A0A1A2A3A4A5',
  'D3F7D3F7D3F7',
  '000000000000',
  'B0B1B2B3B4B5',
  '4D3A99C351DD',
  '1A982C7E459A',
  'AABBCCDDEEFF',
  '574343467632', // Sega Aime / Bandai Namco Banapassport ("WCCFv2")
];

export const NTAG_PROFILES = {
  NTAG203: {
    totalPages: 42, userStart: 4, userEnd: 39, userBytes: 144,
    dynLockPage: 40, cfg0Page: null, cfg1Page: null, pwdPage: null, packPage: null,
    ccSize: 0x12, supportsPwd: false,
  },
  NTAG210: {
    totalPages: 20, userStart: 4, userEnd: 15, userBytes: 48,
    dynLockPage: null, cfg0Page: 16, cfg1Page: 17, pwdPage: 18, packPage: 19,
    ccSize: 0x06, supportsPwd: true,
  },
  NTAG212: {
    totalPages: 41, userStart: 4, userEnd: 35, userBytes: 128,
    dynLockPage: 36, cfg0Page: 37, cfg1Page: 38, pwdPage: 39, packPage: 40,
    ccSize: 0x10, supportsPwd: true,
  },
  NTAG213: {
    totalPages: 45, userStart: 4, userEnd: 39, userBytes: 144,
    dynLockPage: 40, cfg0Page: 41, cfg1Page: 42, pwdPage: 43, packPage: 44,
    ccSize: 0x12, supportsPwd: true,
  },
  NTAG215: {
    totalPages: 135, userStart: 4, userEnd: 129, userBytes: 504,
    dynLockPage: 130, cfg0Page: 131, cfg1Page: 132, pwdPage: 133, packPage: 134,
    ccSize: 0x3E, supportsPwd: true,
  },
  NTAG216: {
    totalPages: 231, userStart: 4, userEnd: 225, userBytes: 888,
    dynLockPage: 226, cfg0Page: 227, cfg1Page: 228, pwdPage: 229, packPage: 230,
    ccSize: 0x6D, supportsPwd: true,
  },
  'NTAG I2C Plus 1K': {
    totalPages: 256, userStart: 4, userEnd: 225, userBytes: 888,
    dynLockPage: 226, cfg0Page: 227, cfg1Page: 228, pwdPage: 229, packPage: 230,
    ccSize: 0x6D, supportsPwd: true, isI2c: true,
  },
  'NTAG I2C Plus 2K': {
    totalPages: 512, userStart: 4, userEnd: 225, userBytes: 1912,
    dynLockPage: 226, cfg0Page: 227, cfg1Page: 228, pwdPage: 229, packPage: 230,
    ccSize: 0xEA, supportsPwd: true, isI2c: true,
  },
  'MIFARE Ultralight': {
    totalPages: 16, userStart: 4, userEnd: 15, userBytes: 48,
    dynLockPage: null, cfg0Page: null, cfg1Page: null, pwdPage: null, packPage: null,
    ccSize: 0x06, supportsPwd: false,
  },
  'MIFARE Ultralight EV1 (48B)': {
    totalPages: 20, userStart: 4, userEnd: 15, userBytes: 48,
    dynLockPage: null, cfg0Page: 16, cfg1Page: 17, pwdPage: 18, packPage: 19,
    ccSize: 0x06, supportsPwd: true,
  },
  'MIFARE Ultralight EV1 (128B)': {
    totalPages: 41, userStart: 4, userEnd: 35, userBytes: 128,
    dynLockPage: 36, cfg0Page: 37, cfg1Page: 38, pwdPage: 39, packPage: 40,
    ccSize: 0x10, supportsPwd: true,
  },
  'MIFARE Ultralight C': {
    totalPages: 48, userStart: 4, userEnd: 39, userBytes: 144,
    dynLockPage: 40, cfg0Page: 42, cfg1Page: 43, pwdPage: null, packPage: null,
    ccSize: 0x12, supportsPwd: false,
  },
  'NTAG 223 DNA': {
    totalPages: 60, userStart: 4, userEnd: 39, userBytes: 144,
    dynLockPage: 40, dynLockGranularity: 2,
    cfg0Page: 41, cfg1Page: 42, pwdPage: 43, packPage: 44,
    keyCfgPage: 45, ttCfgPage: null, cntLimPage: 47,
    aesKeyPage: null, sunKeyPage: 52, cttCfg0Page: null, cttCfg1Page: null,
    ccSize: 0x12, supportsPwd: true, supportsAesAuth: false,
    isNtag22x: true, hasStatusDetect: false, sigBytes: 48,
  },
  'NTAG 223 DNA StatusDetect': {
    totalPages: 60, userStart: 4, userEnd: 39, userBytes: 144,
    dynLockPage: 40, dynLockGranularity: 2,
    cfg0Page: 41, cfg1Page: 42, pwdPage: 43, packPage: 44,
    keyCfgPage: 45, ttCfgPage: 46, cntLimPage: 47,
    aesKeyPage: null, sunKeyPage: 52, cttCfg0Page: 56, cttCfg1Page: 57,
    ccSize: 0x12, supportsPwd: true, supportsAesAuth: false,
    isNtag22x: true, hasStatusDetect: true, sigBytes: 48,
  },
  'NTAG 224 DNA': {
    totalPages: 76, userStart: 4, userEnd: 55, userBytes: 208,
    dynLockPage: 56, dynLockGranularity: 4,
    cfg0Page: 57, cfg1Page: 58, pwdPage: null, packPage: null,
    keyCfgPage: 61, ttCfgPage: null, cntLimPage: 63,
    aesKeyPage: 64, sunKeyPage: 68, cttCfg0Page: null, cttCfg1Page: null,
    ccSize: 0x1A, supportsPwd: false, supportsAesAuth: true,
    isNtag22x: true, hasStatusDetect: false, sigBytes: 48,
  },
  'NTAG 224 DNA StatusDetect': {
    totalPages: 76, userStart: 4, userEnd: 55, userBytes: 208,
    dynLockPage: 56, dynLockGranularity: 4,
    cfg0Page: 57, cfg1Page: 58, pwdPage: null, packPage: null,
    keyCfgPage: 61, ttCfgPage: 62, cntLimPage: 63,
    aesKeyPage: 64, sunKeyPage: 68, cttCfg0Page: 72, cttCfg1Page: 73,
    ccSize: 0x1A, supportsPwd: false, supportsAesAuth: true,
    isNtag22x: true, hasStatusDetect: true, sigBytes: 48,
  },
  'MIFARE Ultralight Nano': {
    totalPages: 14, userStart: 4, userEnd: 13, userBytes: 40,
    dynLockPage: null, cfg0Page: null, cfg1Page: null, pwdPage: null, packPage: null,
    ccSize: 0x05, supportsPwd: false, hasReadSig: true, sigBytes: 32,
  },
  'MIFARE Ultralight AES': {
    totalPages: 60, readablePages: 48, userStart: 4, userEnd: 39, userBytes: 144,
    dynLockPage: 40, dynLockGranularity: 2,
    cfg0Page: 41, cfg1Page: 42, pwdPage: null, packPage: null,
    dataProtKeyPage: 48, uidRetrKeyPage: 52, origKeyPage: 56,
    ccSize: 0x12, supportsPwd: false, supportsAesAuth: true,
    isUltralightAes: true, hasReadSig: true, sigBytes: 48,
  },
  NTAG210u: {
    totalPages: 20, userStart: 4, userEnd: 15, userBytes: 48,
    dynLockPage: null, cfg0Page: 16, cfg1Page: 17, pwdPage: 18, packPage: 19,
    ccSize: 0x06, supportsPwd: true,
  },
  'NTAG213 TT': {
    totalPages: 45, userStart: 4, userEnd: 39, userBytes: 144,
    dynLockPage: 40, cfg0Page: 41, cfg1Page: 42, pwdPage: 43, packPage: 44, ttMsgPage: 45,
    ccSize: 0x12, supportsPwd: true, hasTagTamper213: true,
  },
  NTAG213F: {
    totalPages: 45, userStart: 4, userEnd: 39, userBytes: 144,
    dynLockPage: 40, cfg0Page: 41, cfg1Page: 42, pwdPage: 43, packPage: 44,
    ccSize: 0x12, supportsPwd: true, hasFieldDetect: true,
  },
  NTAG216F: {
    totalPages: 231, userStart: 4, userEnd: 225, userBytes: 888,
    dynLockPage: 226, cfg0Page: 227, cfg1Page: 228, pwdPage: 229, packPage: 230,
    ccSize: 0x6D, supportsPwd: true, hasFieldDetect: true,
  },
  'NTAG I2C 1K': {
    totalPages: 256, userStart: 4, userEnd: 225, userBytes: 888,
    dynLockPage: 226, cfg0Page: null, cfg1Page: null, pwdPage: null, packPage: null,
    ccSize: 0x6D, supportsPwd: false, isI2c: true, isI2cLegacy: true,
  },
  'NTAG I2C 2K': {
    totalPages: 512, userStart: 4, userEnd: 225, userBytes: 1904,
    dynLockPage: 226, cfg0Page: null, cfg1Page: null, pwdPage: null, packPage: null,
    ccSize: 0xEA, supportsPwd: false, isI2c: true, isI2cLegacy: true,
  },
  'Infineon my-d move': {
    totalPages: 38, userStart: 4, userEnd: 35, userBytes: 128,
    dynLockPage: 36, cfg0Page: null, cfg1Page: null, pwdPage: null, packPage: null,
    ccSize: 0x10, supportsPwd: false, vendor: 'Infineon',
  },
  'Infineon my-d NFC': {
    totalPages: 256, userStart: 4, userEnd: 253, userBytes: 1000,
    dynLockPage: 254, cfg0Page: null, cfg1Page: null, pwdPage: null, packPage: null,
    ccSize: 0x7D, supportsPwd: false, vendor: 'Infineon',
  },
  ST25TN512: {
    totalPages: 32, userStart: 4, userEnd: 19, userBytes: 64,
    dynLockPage: null, cfg0Page: 26, cfg1Page: 27, pwdPage: null, packPage: null,
    ccSize: 0x08, supportsPwd: false, vendor: 'STMicroelectronics',
  },
  ST25TN01K: {
    totalPages: 52, userStart: 4, userEnd: 43, userBytes: 160,
    dynLockPage: 44, cfg0Page: 46, cfg1Page: 47, pwdPage: null, packPage: null,
    ccSize: 0x14, supportsPwd: false, vendor: 'STMicroelectronics',
  },
};

export const URI_PREFIXES = [
  '',
  'http://www.',
  'https://www.',
  'http://',
  'https://',
  'tel:',
  'mailto:',
  'ftp://anonymous:anonymous@',
  'ftp://ftp.',
  'ftps://',
  'sftp://',
  'smb://',
  'nfs://',
  'ftp://',
  'dav://',
  'news:',
  'telnet://',
  'imap:',
  'rtsp://',
  'urn:',
  'pop:',
  'sip:',
  'sips:',
  'tftp:',
  'btspp://',
  'btl2cap://',
  'btgoep://',
  'tcpobex://',
  'irdaobex://',
  'file://',
  'urn:epc:id:',
  'urn:epc:tag:',
  'urn:epc:pat:',
  'urn:epc:raw:',
  'urn:epc:',
  'urn:nfc:',
];

export const TERMINAL_PRESETS = [
  { name: 'GetFirmwareVersion', payload: '02', desc: 'Read IC, firmware ver/rev & supported protocols' },
  { name: 'GetGeneralStatus', payload: '04', desc: 'Last error, RF field, active targets, SAM' },
  { name: 'SAMConfiguration (Normal)', payload: '14 01 14 01', desc: 'Normal mode, timeout 1s, IRQ enabled' },
  { name: 'InListPassiveTarget (Type A)', payload: '4A 01 00', desc: 'Poll for 1 ISO14443-A tag (106 kbps)' },
  { name: 'InListPassiveTarget (FeliCa 212k)', payload: '4A 01 01 00 FF FF 00 00', desc: 'Poll for FeliCa 212 kbps' },
  { name: 'InListPassiveTarget (Type B)', payload: '4A 01 03 00', desc: 'Poll for ISO14443-B tag' },
  { name: 'InListPassiveTarget (Jewel)', payload: '4A 01 04', desc: 'Poll for Innovision Jewel / Topaz' },
  { name: 'InAutoPoll (Type A/B/FeliCa)', payload: '60 01 01 00 03 01', desc: 'Autonomous multi-protocol poll' },
  { name: 'RF Field ON', payload: '32 01 01', desc: 'Turn RF carrier field ON' },
  { name: 'RF Field OFF', payload: '32 01 00', desc: 'Turn RF carrier field OFF' },
  { name: 'ReadGPIO', payload: '0C', desc: 'Read P3, P7, and I0/I1 pins' },
  { name: 'Diagnose: Comm Line', payload: '00 00 01 02 03 04', desc: 'Serial loopback test' },
  { name: 'Diagnose: ROM Test', payload: '00 01', desc: 'Internal ROM checksum self-test' },
  { name: 'Diagnose: RAM Test', payload: '00 02', desc: 'Internal RAM self-test' },
  { name: 'Diagnose: Polling to Target', payload: '00 04', desc: 'Count failed polls out of 128' },
  { name: 'Diagnose: Card Presence', payload: '00 06', desc: 'ISO14443-4 attention request' },
  { name: 'Diagnose: Antenna Test', payload: '00 07 01', desc: 'Self antenna continuity/load test' },
  { name: 'InDataExchange: NTAG GET_VERSION', payload: '40 01 60', desc: 'Read NTAG21x version bytes' },
  { name: 'InDataExchange: Read Pages 0-3', payload: '40 01 30 00', desc: 'Read 16 bytes starting at page 0' },
  { name: 'InRelease (All)', payload: '52 00', desc: 'Release all active targets' },
  { name: 'TgGetTargetStatus', payload: '8A', desc: 'Query card emulation state' },
];

export function fmtHex(bytes) {
  if (!bytes || !bytes.length) return '';
  return Array.from(bytes, (b) => b.toString(16).toUpperCase().padStart(2, '0')).join(' ');
}

export function fmtHexCompact(bytes) {
  if (!bytes || !bytes.length) return '';
  return Array.from(bytes, (b) => b.toString(16).toUpperCase().padStart(2, '0')).join('');
}

export function parseHex(str) {
  const cleaned = String(str || '').replace(/[^0-9a-fA-F]/g, '');
  if (cleaned.length % 2 !== 0) {
    throw new Error(`Odd number of hex digits (${cleaned.length})`);
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + (a ? a.length : 0), 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    if (!a || !a.length) continue;
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function equalBytes(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function errorName(code) {
  const err = code & 0x3F;
  return ERROR_CODES[err] || `Unknown error 0x${err.toString(16).toUpperCase().padStart(2, '0')}`;
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
