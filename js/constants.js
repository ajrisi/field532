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
};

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
