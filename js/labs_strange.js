// Field532 Extended RF, Protocol & Hardware Labs
// 1. Apple ECP (Enhanced Contactless Polling) Frame Injector
// 2. Post-0xFE Stego Vault (Optional AES-128-CBC + CMAC)
// 3. Contactless Security Key (YubiKey/FIDO2/PIV/OpenPGP), ePassport (ICAO 9303) & Silicon Forensics
// 4. FeliCa Transit Card Decoder (Suica / PASMO / ICOCA Service 0x090F)
// 5. Dual-Card Simultaneous Presence Verification (MaxTg=2)
// 6. 13.56 MHz Harmonic Radio Guide & Rhythm Beacon
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import {
  fmtHex, fmtHexCompact, parseHex, concatBytes, equalBytes, sleep,
  MIFARE_CMD_READ, MIFARE_CMD_UL_WRITE, NTAG_CMD_GET_VERSION, NTAG_CMD_READ_SIG, NTAG_PROFILES,
} from './constants.js';
import { PN532Error } from './pn532.js';
import { sendRawIso14443A, unlockGen1aMagic } from './ciuhacks.js';
import { aes128CbcEncrypt, aes128CbcDecrypt, aes128Cmac, verifyNxpOriginalitySignature } from './crypto_extra.js';

// =============================================================================
// 1. APPLE ECP 1.0 & ECP 2.0 (ENHANCED CONTACTLESS POLLING) TOOLING & DECODER
// =============================================================================

export const APPLE_ECP_PRESETS = [
  { id: 'transit', name: 'ECP 2.0 - Express Transit (Generic)', hex: '6A 02 C8 01 00 03 00 02 79 00 00 00 00 00 00', desc: 'Wakes Apple Wallet Express Transit on nearby iPhone/Watch' },
  { id: 'suica', name: 'ECP 2.0 - Express Transit (Suica / PASMO)', hex: '6A 02 C8 01 00 03 00 02 03 00 00 00 00 00 00', desc: 'Japanese FeliCa Express Transit wakeup frame (TCI 030000)' },
  { id: 'clipper', name: 'ECP 2.0 - Express Transit (Clipper)', hex: '6A 02 C8 01 00 03 00 02 03 04 00 00 00 00 00', desc: 'Bay Area Clipper Express Transit wakeup frame' },
  { id: 'omny', name: 'ECP 2.0 - Open-Loop EMV Transit (OMNY)', hex: '6A 02 C8 01 00 03 00 01 00 00 00 00 00 00 00', desc: 'EMV open-loop Express Transit terminal frame' },
  { id: 'homekey', name: 'ECP 2.0 - Apple HomeKey / Access', hex: '6A 02 C8 01 00 03 02 06 00 00 00 00 00 00 00', desc: 'Wakes Apple Wallet HomeKey / Express Access passes' },
  { id: 'student', name: 'ECP 2.0 - Student / Corporate ID', hex: '6A 02 C8 01 00 03 02 03 00 00 00 00 00 00 00', desc: 'Wakes Apple Wallet Student ID / Corporate Access badges' },
  { id: 'carkey', name: 'ECP 2.0 - CCC Digital Car Key', hex: '6A 02 C8 01 00 03 02 01 00 00 00 00 00 00 00', desc: 'Car Connectivity Consortium Digital Key Express wakeup' },
  { id: 'gymkit', name: 'ECP 2.0 - Apple GymKit', hex: '6A 02 C8 01 00 03 00 00 00 00 00 00 00 00 00', desc: 'Apple Watch GymKit NFC pairing wakeup frame' },
  { id: 'vas', name: 'ECP 1.0 - Apple Pay VAS Only', hex: '6A 01 00 00 02', desc: 'Legacy ECP 1.0 Value Added Services loyalty/pass wakeup' },
  { id: 'vas_emv', name: 'ECP 1.0 - Apple Pay VAS + EMV', hex: '6A 01 00 00 01', desc: 'Legacy ECP 1.0 combined VAS + Payment terminal wakeup' },
];

export const ECP2_TERMINAL_TYPES = {
  0x00: 'Payment / Transit / GymKit',
  0x01: 'Transit (Legacy)',
  0x02: 'Access / HomeKey / CarKey / Student ID',
};

export const ECP2_SUBTYPES = {
  '00:00': 'GymKit / Generic',
  '00:01': 'Open-Loop EMV Transit',
  '00:02': 'Closed-Loop Express Transit (TCI)',
  '02:01': 'CCC Digital Car Key',
  '02:03': 'Student / Corporate Access Badge',
  '02:06': 'Apple HomeKey Smart Lock',
};

export function buildAppleEcp2Frame({ terminalType = 0x02, subType = 0x06, tciHex = '000000' } = {}) {
  const tci = parseHex(tciHex);
  const tci3 = new Uint8Array(3);
  tci3.set(tci.slice(0, 3));
  const frame = concatBytes(
    new Uint8Array([0x6A, 0x02, 0xC8, 0x01, 0x00, 0x03, terminalType & 0xFF, subType & 0xFF]),
    tci3,
    new Uint8Array([0x00, 0x00, 0x00, 0x00]),
  );
  return fmtHex(frame);
}

export function decodeAppleEcpFrame(hex) {
  const b = parseHex(hex);
  if (b.length < 5 || b[0] !== 0x6A) {
    return { valid: false, summary: 'Not an Apple ECP frame (must begin with 0x6A and be >=5 bytes)' };
  }
  const ver = b[1];
  if (ver === 0x01) {
    const modes = { 0x00: 'EMV Payment Only', 0x01: 'VAS + EMV Payment', 0x02: 'VAS Only' };
    return {
      valid: true,
      version: 'ECP 1.0',
      summary: `ECP 1.0 | Mode=0x${b[4].toString(16).padStart(2, '0')} (${modes[b[4]] || 'Custom'}) | Length=${b.length}B`,
    };
  }
  if (ver === 0x02 && b.length >= 11) {
    const tt = b[6];
    const st = b[7];
    const key = `${tt.toString(16).padStart(2, '0')}:${st.toString(16).padStart(2, '0')}`;
    const tci = fmtHexCompact(b.slice(8, 11));
    return {
      valid: true,
      version: 'ECP 2.0',
      terminalType: ECP2_TERMINAL_TYPES[tt] || `0x${tt.toString(16).toUpperCase()}`,
      subType: ECP2_SUBTYPES[key] || `0x${st.toString(16).toUpperCase()}`,
      tci,
      summary: `ECP 2.0 | ${ECP2_SUBTYPES[key] || `Type 0x${tt.toString(16)}/0x${st.toString(16)}`} | TCI=${tci} | ${b.length}B`,
    };
  }
  return { valid: true, version: `ECP v${ver}`, summary: `Apple ECP v${ver} (${b.length}B)` };
}

export async function sendAppleEcpFrame(drv, hexOrPresetId = 'transit') {
  const preset = APPLE_ECP_PRESETS.find((p) => p.id === hexOrPresetId);
  const frameHex = preset ? preset.hex : hexOrPresetId;
  if (!drv.rfFieldOn) await drv.setRfField(true);
  const res = await sendRawIso14443A(drv, frameHex, { txCrc: true, rxCrc: true, txLastBits: 8 });
  const decoded = decodeAppleEcpFrame(frameHex);
  drv.log.add(`Apple ECP TX (${preset ? preset.name : decoded.version || 'Custom'}): ${frameHex}`, { level: 'info', category: 'pn532' });
  return { name: preset ? preset.name : (decoded.version || 'Custom ECP'), frameHex, decoded, ...res };
}

/**
 * Perform a real Apple Express Mode wakeup + ISO 14443-A poll cycle:
 * sends the ECP frame via InCommunicateThru, then immediately polls InListPassiveTarget
 * to capture the woken iPhone/Apple Watch UID, ATQA, and SAK.
 */
export async function sendEcpAndPollCycle(drv, frameHex) {
  await sendAppleEcpFrame(drv, frameHex);
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 250).catch(() => []);
  if (!targets.length) return { wokeDevice: false, uid: '', sak: '', atqa: '' };
  const t = targets[0];
  return {
    wokeDevice: true,
    uid: fmtHex(t.uid),
    atqa: fmtHex(t.atqa),
    sak: `0x${(t.sak ?? 0).toString(16).toUpperCase().padStart(2, '0')}`,
  };
}

// =============================================================================
// 2. POST-0xFE HIDDEN STORAGE VAULT (OPTIONAL AES-128-CBC + CMAC)
// =============================================================================

const STEGO_MAGIC = new Uint8Array([0xF5, 0x32]);       // AES-128-CBC + CMAC encrypted vault
const STEGO_PLAIN_MAGIC = new Uint8Array([0xF5, 0x33]); // Unencrypted integrity-checked vault
const STEGO_SALT = parseHex('4649454C44353332535445474F4B4559'); // "FIELD532STEGOKEY"

function deriveVaultKey(passphrase) {
  const pw = new TextEncoder().encode(String(passphrase || ''));
  if (!pw.length) throw new Error('This post-0xFE vault is AES-128 encrypted; enter its passphrase to decrypt');
  return aes128Cmac(STEGO_SALT, pw);
}

/**
 * Pack a plaintext string into a Field532 post-0xFE vault blob:
 * - With passphrase:    [0xF5, 0x32, lenHi, lenLo, iv(16), ciphertext(N*16), cmac4(4)]
 * - Without passphrase: [0xF5, 0x33, lenHi, lenLo, utf8Payload(len), cmac4(4)]
 */
export function packStegoVault(plaintext, passphrase = '', ivOverride = null) {
  const pt = new TextEncoder().encode(String(plaintext || ''));
  const pwStr = String(passphrase || '');
  if (!pwStr.length) {
    const body = concatBytes(STEGO_PLAIN_MAGIC, new Uint8Array([(pt.length >> 8) & 0xFF, pt.length & 0xFF]), pt);
    const mac = aes128Cmac(STEGO_SALT, body).slice(0, 4);
    return concatBytes(body, mac);
  }

  const key = deriveVaultKey(pwStr);
  const padLen = 16 - (pt.length % 16);
  const padded = new Uint8Array(pt.length + padLen);
  padded.set(pt);
  padded.fill(padLen, pt.length); // PKCS#7 padding

  const iv = ivOverride ? new Uint8Array(ivOverride) : new Uint8Array(16);
  if (!ivOverride) {
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) crypto.getRandomValues(iv);
    else for (let i = 0; i < 16; i++) iv[i] = Math.floor(Math.random() * 256);
  }
  const ct = aes128CbcEncrypt(padded, key, iv);
  const header = concatBytes(STEGO_MAGIC, new Uint8Array([(pt.length >> 8) & 0xFF, pt.length & 0xFF]), iv, ct);
  const mac = aes128Cmac(key, header).slice(0, 4);
  return concatBytes(header, mac);
}

/**
 * Locate the 0xF532 (encrypted) or 0xF533 (unencrypted) vault marker inside trailing bytes,
 * verify CMAC integrity, and decode/decrypt the payload.
 */
export function unpackStegoVault(rawBytes, passphrase = '') {
  let start = -1;
  let isEncrypted = false;
  for (let i = 0; i + 8 <= rawBytes.length; i++) {
    if (rawBytes[i] === 0xF5 && rawBytes[i + 1] === 0x32 && i + 26 <= rawBytes.length) {
      start = i;
      isEncrypted = true;
      break;
    }
    if (rawBytes[i] === 0xF5 && rawBytes[i + 1] === 0x33) {
      start = i;
      isEncrypted = false;
      break;
    }
  }
  if (start < 0) throw new Error('No Field532 hidden storage vault (0xF532 / 0xF533) found after NDEF terminator');

  const ptLen = (rawBytes[start + 2] << 8) | rawBytes[start + 3];
  if (!isEncrypted) {
    const bodyEnd = start + 4 + ptLen;
    if (bodyEnd + 4 > rawBytes.length) throw new Error('Truncated post-0xFE vault payload');
    const body = rawBytes.slice(start, bodyEnd);
    const macGot = rawBytes.slice(bodyEnd, bodyEnd + 4);
    const macExp = aes128Cmac(STEGO_SALT, body).slice(0, 4);
    if (!equalBytes(macGot, macExp)) throw new Error('Corrupted post-0xFE vault payload (integrity check failed)');
    const pt = rawBytes.slice(start + 4, bodyEnd);
    return {
      offset: start,
      plaintext: new TextDecoder('utf-8', { fatal: false }).decode(pt),
      byteLength: ptLen,
      vaultBytes: body.length + 4,
      encrypted: false,
    };
  }

  const key = deriveVaultKey(passphrase);
  const ctLen = Math.ceil((ptLen + 1) / 16) * 16;
  const bodyEnd = start + 4 + 16 + ctLen;
  if (bodyEnd + 4 > rawBytes.length) throw new Error('Truncated post-0xFE vault payload');

  const body = rawBytes.slice(start, bodyEnd);
  const macGot = rawBytes.slice(bodyEnd, bodyEnd + 4);
  const macExp = aes128Cmac(key, body).slice(0, 4);
  if (!equalBytes(macGot, macExp)) throw new Error('Wrong passphrase or corrupted post-0xFE vault (CMAC mismatch)');

  const iv = rawBytes.slice(start + 4, start + 20);
  const ct = rawBytes.slice(start + 20, bodyEnd);
  const padded = aes128CbcDecrypt(ct, key, iv);
  const pt = padded.slice(0, ptLen);
  return {
    offset: start,
    plaintext: new TextDecoder('utf-8', { fatal: false }).decode(pt),
    byteLength: ptLen,
    vaultBytes: body.length + 4,
    encrypted: true,
  };
}

function findNdefTerminatorOffset(userBytes) {
  let i = 0;
  while (i < userBytes.length) {
    const t = userBytes[i];
    if (t === 0x00) { i++; continue; }
    if (t === 0xFE) return i;
    if (i + 1 >= userBytes.length) break;
    let len = userBytes[i + 1];
    let hdr = 2;
    if (len === 0xFF && i + 3 < userBytes.length) {
      len = (userBytes[i + 2] << 8) | userBytes[i + 3];
      hdr = 4;
    }
    i += hdr + len;
  }
  return -1;
}

export async function writeStegoVaultToTag(drv, plaintext, passphrase = '') {
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
  if (!targets.length) throw new PN532Error('No Type 2 NTAG tag detected');
  if ((targets[0].sak ?? 0) !== 0x00) {
    throw new PN532Error(`Post-0xFE Stego Vault requires an NFC Forum Type 2 (NTAG/Ultralight) tag (detected SAK=0x${(targets[0].sak ?? 0).toString(16).padStart(2, '0')})`);
  }
  const tg = targets[0].tg;

  // Read CC (page 3) to determine capacity safely (never guess NTAG215 on unknown CC!)
  const r0 = await drv.inDataExchange(tg, new Uint8Array([MIFARE_CMD_READ, 0]));
  if (r0.status !== 0 || r0.data.length < 16) throw new PN532Error('Failed to read tag header');
  const ccMagic = r0.data[12];
  const ccSize = r0.data[14];
  const profile = ccMagic === 0xE1 ? Object.values(NTAG_PROFILES).find((p) => p.ccSize === ccSize) : null;
  if (!profile) {
    throw new PN532Error(`Unrecognized Type 2 Capability Container (CC=${fmtHex(r0.data.slice(12, 16))}) - format the tag as NDEF first so capacity is known and lock/config pages cannot be overwritten`);
  }

  // Read user memory to locate 0xFE terminator
  const userBuf = new Uint8Array(profile.userBytes);
  for (let p = profile.userStart; p <= profile.userEnd; p += 4) {
    const rd = await drv.inDataExchange(tg, new Uint8Array([MIFARE_CMD_READ, p]));
    if (rd.status !== 0 || rd.data.length < 16) break;
    const byteOff = (p - profile.userStart) * 4;
    const take = Math.min(16, userBuf.length - byteOff);
    userBuf.set(rd.data.slice(0, take), byteOff);
  }

  let termOff = findNdefTerminatorOffset(userBuf);
  if (termOff < 0) termOff = 0;
  // Align vault start to next 4-byte page boundary strictly AFTER 0xFE
  const startByte = Math.ceil((termOff + 2) / 4) * 4;
  const encrypted = Boolean(String(passphrase || '').length);
  const vault = packStegoVault(plaintext, passphrase);
  if (startByte + vault.length > userBuf.length) {
    throw new PN532Error(`Post-0xFE vault (${vault.length}B) does not fit in ${userBuf.length - startByte}B free space after 0xFE`);
  }

  const startPage = profile.userStart + Math.floor(startByte / 4);
  const totalPages = Math.ceil(vault.length / 4);
  const paddedVault = new Uint8Array(totalPages * 4);
  paddedVault.set(vault);

  for (let i = 0; i < totalPages; i++) {
    const page = startPage + i;
    const w = await drv.inDataExchange(tg, concatBytes(new Uint8Array([MIFARE_CMD_UL_WRITE, page]), paddedVault.slice(i * 4, (i + 1) * 4)));
    if (w.status !== 0) throw new PN532Error(`Post-0xFE vault write failed at page ${page}`);
  }
  drv.log.add(`Wrote ${vault.length}B ${encrypted ? 'AES-128 encrypted' : 'unencrypted'} post-0xFE vault at page ${startPage}`, { level: 'tag', category: 'tag' });
  return { startPage, vaultBytes: vault.length, freeAfterFe: userBuf.length - startByte, encrypted };
}

export async function readStegoVaultFromTag(drv, passphrase = '') {
  const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1500);
  if (!targets.length) throw new PN532Error('No Type 2 NTAG tag detected');
  const tg = targets[0].tg;

  const r0 = await drv.inDataExchange(tg, new Uint8Array([MIFARE_CMD_READ, 0]));
  if (r0.status !== 0 || r0.data.length < 16) throw new PN532Error('Failed to read tag header');
  const ccSize = r0.data[14];
  const profile = Object.values(NTAG_PROFILES).find((p) => p.ccSize === ccSize) || NTAG_PROFILES.NTAG215;

  const userBuf = new Uint8Array(profile.userBytes);
  for (let p = profile.userStart; p <= profile.userEnd; p += 4) {
    const rd = await drv.inDataExchange(tg, new Uint8Array([MIFARE_CMD_READ, p]));
    if (rd.status !== 0 || rd.data.length < 16) break;
    const byteOff = (p - profile.userStart) * 4;
    const take = Math.min(16, userBuf.length - byteOff);
    userBuf.set(rd.data.slice(0, take), byteOff);
  }
  const termOff = findNdefTerminatorOffset(userBuf);
  const searchSlice = termOff >= 0 ? userBuf.slice(termOff + 1) : userBuf;
  return unpackStegoVault(searchSlice, passphrase);
}

// =============================================================================
// 3. SECURITY KEY, ePASSPORT (ICAO 9303) & SILICON CLONE FORENSICS SCANNER
// =============================================================================

export const KNOWN_SMARTCARD_APPLETS = [
  { name: 'FIDO2 / CTAP2 / U2F Security Key', aid: 'A0000006472F0001' },
  { name: 'PIV (NIST SP 800-73 / YubiKey)', aid: 'A000000308' },
  { name: 'OpenPGP Smartcard', aid: 'D27600012401' },
  { name: 'YubiKey OTP', aid: 'A000000527200101' },
  { name: 'YubiKey OATH', aid: 'A0000005272101' },
  { name: 'ICAO 9303 ePassport / eMRTD', aid: 'A0000002471001' },
  { name: 'NFC Forum NDEF Type 4', aid: 'D2760000850101' },
];

export async function scanSmartcardAppletsAndForensics(drv) {
  const t0 = performance.now();
  let targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 1200);
  if (!targets.length) targets = await drv.inListPassiveTarget(1, 0x03, new Uint8Array(0), 500).catch(() => []);
  const pollMs = Math.round((performance.now() - t0) * 10) / 10;
  if (!targets.length) throw new PN532Error('No ISO 14443-A/B card, security key, or ePassport detected');

  const t = targets[0];
  const sak = t.sak ?? 0;
  const uidHex = fmtHex(t.uid);
  const findings = [];
  const applets = [];

  // Probe ISO 7816-4 applets (read-only SELECT by AID)
  if ((sak & 0x20) || t.protocol === 'ISO14443-B') {
    for (const app of KNOWN_SMARTCARD_APPLETS) {
      const aid = parseHex(app.aid);
      const apdu = concatBytes(new Uint8Array([0x00, 0xA4, 0x04, 0x00, aid.length]), aid, new Uint8Array([0x00]));
      try {
        const r = await drv.inDataExchange(t.tg, apdu, 1000);
        if (r.status === 0 && r.data.length >= 2 && r.data[r.data.length - 2] === 0x90 && r.data[r.data.length - 1] === 0x00) {
          const respData = r.data.slice(0, -2);
          applets.push({
            name: app.name,
            aid: app.aid,
            infoAscii: Array.from(respData, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('').slice(0, 48),
          });
        }
      } catch {}
    }
  } else if (sak === 0x00) {
    // Type 2 Silicon Forensics: GET_VERSION + ECDSA 0x3C
    try {
      const gv = await drv.inDataExchange(t.tg, new Uint8Array([NTAG_CMD_GET_VERSION]), 600);
      if (gv.status === 0 && gv.data.length >= 8) findings.push(`GET_VERSION: ${fmtHex(gv.data.slice(0, 8))}`);
    } catch {}
    try {
      const sig = await drv.inDataExchange(t.tg, new Uint8Array([NTAG_CMD_READ_SIG, 0x00]), 600);
      if (sig.status === 0 && sig.data.length >= 32) {
        const sigSlice = sig.data.length >= 48 ? sig.data.slice(0, 48) : sig.data.slice(0, 32);
        const v = verifyNxpOriginalitySignature(t.uid, sigSlice);
        findings.push(v.verified ? `Genuine NXP Silicon (${v.keyName})` : `READ_SIG (${sigSlice.length}B) present but unverified (possible compatible/clone)`);
      }
    } catch {}
  } else if ([0x08, 0x18].includes(sak)) {
    // MIFARE Classic Gen1a backdoor fingerprint (always restore CIU & cycle RF to exit backdoor mode)
    try {
      const ul = await unlockGen1aMagic(drv);
      findings.push(ul.unlocked ? 'Gen1a Magic Clone Detected (0x40/0x43 backdoor ACK)' : 'Standard MIFARE Classic / Non-Gen1a');
      if (ul.unlocked && ul.restore) await ul.restore();
    } catch {}
  }

  let classification = t.protocol;
  if (applets.some((a) => a.aid === 'A0000002471001')) classification = 'ICAO 9303 ePassport / National ID';
  else if (applets.some((a) => a.aid.startsWith('A000000647') || a.aid.startsWith('A000000527'))) classification = 'Hardware Security Key (YubiKey / FIDO2)';
  else if (pollMs > 25 && (sak & 0x20)) classification = 'Possible Phone HCE / Active Emulator (High Latency)';
  else if (findings.some((f) => f.includes('Genuine NXP'))) classification = 'Genuine NXP Passive Silicon';
  else if (findings.some((f) => f.includes('Gen1a'))) classification = 'Gen1a Magic MIFARE Clone';

  return { uid: uidHex, protocol: t.protocol, sak: `0x${sak.toString(16).toUpperCase().padStart(2, '0')}`, pollMs, classification, applets, findings };
}

// =============================================================================
// 4. FELICA TRANSIT CARD DECODER (SUICA / PASMO / ICOCA SERVICE 0x090F)
// =============================================================================

const FELICA_TRANSIT_TYPES = {
  0x01: 'Rail / Ticket Gate',
  0x02: 'Charge / Top-Up',
  0x03: 'Ticket Purchase',
  0x04: 'Fare Adjustment',
  0x07: 'New Card Issue',
  0x14: 'Auto-Charge',
  0x15: 'Auto-Charge',
  0x46: 'Bus / Tram',
  0xC7: 'POS / Store Purchase',
  0xC8: 'Vending Machine',
};

export function decodeFeliCaTransitBlock(block16) {
  if (!block16 || block16.length < 16) return null;
  const empty = block16.every((b) => b === 0x00);
  if (empty) return null;
  const proc = block16[1];
  const dateWord = (block16[4] << 8) | block16[5];
  const year = 2000 + ((dateWord >> 9) & 0x7F);
  const month = (dateWord >> 5) & 0x0F;
  const day = dateWord & 0x1F;
  const balanceYen = block16[10] | (block16[11] << 8); // Little-endian uint16
  return {
    date: `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`,
    type: FELICA_TRANSIT_TYPES[proc] || `Code 0x${proc.toString(16).toUpperCase().padStart(2, '0')}`,
    balanceYen,
    rawHex: fmtHex(block16),
  };
}

export function decodeOctopusBalanceBlock(block16) {
  if (!block16 || block16.length < 4) return null;
  if (block16.every((b) => b === 0x00)) return null;
  const raw = ((block16[0] << 24) | (block16[1] << 16) | (block16[2] << 8) | block16[3]) >>> 0;
  // Standard Hong Kong Octopus encoding: (raw - 350) / 10 = HKD balance (negative allowed down to -35.0 HKD)
  const balanceHkd = +(((raw - 350) / 10).toFixed(1));
  return { raw, balanceHkd, rawHex: fmtHex(block16) };
}

export function decodeFelicaLiteSMcBlock(block16) {
  if (!block16 || block16.length < 16) return null;
  const mcAll = block16[2];
  const sysOp = block16[3];
  const rfPrm = block16[4];
  const ckLock = Boolean(block16[1] & 0x80);
  const mcLocked = mcAll === 0x00;
  return {
    ndefEnabled: Boolean(sysOp & 0x01),
    sysOpHex: `0x${sysOp.toString(16).toUpperCase().padStart(2, '0')}`,
    rfPrmHex: `0x${rfPrm.toString(16).toUpperCase().padStart(2, '0')}`,
    mcLocked,
    ckWriteLocked: ckLock,
    rwLockMaskHex: fmtHex(block16.slice(0, 2)),
    rawHex: fmtHex(block16),
  };
}

export async function readFelicaLiteSSystemBlocks(drv) {
  let targets = await drv.inListPassiveTarget(1, 0x01, new Uint8Array([0x00, 0x88, 0xB4, 0x01, 0x00]), 1200);
  if (!targets.length) targets = await drv.inListPassiveTarget(1, 0x01, new Uint8Array([0x00, 0xFF, 0xFF, 0x01, 0x00]), 1200);
  if (!targets.length) throw new PN532Error('No FeliCa Lite-S card (System Code 0x88B4) detected');
  const t = targets[0];
  const idm = t.uid.slice(0, 8);
  const blockSpecs = [
    [0x80, 'RC (Random Challenge)'],
    [0x81, 'MAC (MAC / MAC_A)'],
    [0x82, 'ID (Card ID / DFC)'],
    [0x83, 'D_ID (Device ID)'],
    [0x84, 'SER_C (Service Code)'],
    [0x85, 'SYS_C (System Code)'],
    [0x86, 'CKV (Card Key Version)'],
    [0x88, 'MC (Memory Config)'],
  ];
  const blocks = [];
  let mcDecoded = null;
  let ckv = null;
  for (const [addr, name] of blockSpecs) {
    // Service 0x000B (Read-Only) -> LE [0x0B, 0x00]
    const body = concatBytes(new Uint8Array([0x06]), idm, new Uint8Array([0x01, 0x0B, 0x00, 0x01, 0x80, addr]));
    const r = await drv.inDataExchange(t.tg, concatBytes(new Uint8Array([body.length + 1]), body), 1200);
    if (r.status === 0 && r.data.length >= 29 && r.data[10] === 0x00) {
      const b16 = r.data.slice(13, 29);
      blocks.push({ addr, addrHex: `0x${addr.toString(16).toUpperCase()}`, name, hex: fmtHex(b16) });
      if (addr === 0x88) mcDecoded = decodeFelicaLiteSMcBlock(b16);
      if (addr === 0x86) ckv = b16[0] | (b16[1] << 8);
    }
  }
  return { idm: fmtHex(idm), ckv, mc: mcDecoded, blocks };
}

export async function readFeliCaTransitHistory(drv, count = 6) {
  let targets = await drv.inListPassiveTarget(1, 0x01, new Uint8Array([0x00, 0x00, 0x03, 0x01, 0x00]), 1200);
  if (!targets.length) targets = await drv.inListPassiveTarget(1, 0x01, new Uint8Array([0x00, 0x80, 0x08, 0x01, 0x00]), 1200);
  if (!targets.length) targets = await drv.inListPassiveTarget(1, 0x01, new Uint8Array([0x00, 0xFF, 0xFF, 0x01, 0x00]), 1200);
  if (!targets.length) throw new PN532Error('No FeliCa transit card (Suica/PASMO/ICOCA/Octopus) detected');
  const t = targets[0];
  const idm = t.uid.slice(0, 8);
  const rides = [];
  for (let b = 0; b < count; b++) {
    // Service 0x090F (Suica/PASMO/ICOCA) -> LE bytes [0x0F, 0x09]
    const body = concatBytes(new Uint8Array([0x06]), idm, new Uint8Array([0x01, 0x0F, 0x09, 0x01, 0x80, b & 0xFF]));
    const r = await drv.inDataExchange(t.tg, concatBytes(new Uint8Array([body.length + 1]), body), 1200);
    if (r.status === 0 && r.data.length >= 29 && r.data[10] === 0x00) {
      const dec = decodeFeliCaTransitBlock(r.data.slice(13, 29));
      if (dec) rides.push({ block: b, ...dec });
    }
  }
  let octopus = null;
  if (!rides.length) {
    // Service 0x0117 (Hong Kong Octopus) -> LE bytes [0x17, 0x01]
    const body = concatBytes(new Uint8Array([0x06]), idm, new Uint8Array([0x01, 0x17, 0x01, 0x01, 0x80, 0x00]));
    const r = await drv.inDataExchange(t.tg, concatBytes(new Uint8Array([body.length + 1]), body), 1200);
    if (r.status === 0 && r.data.length >= 29 && r.data[10] === 0x00) {
      octopus = decodeOctopusBalanceBlock(r.data.slice(13, 29));
    }
  }
  return {
    idm: fmtHex(idm),
    latestBalanceYen: rides.length ? rides[0].balanceYen : null,
    latestBalanceHkd: octopus ? octopus.balanceHkd : null,
    octopus,
    rides,
  };
}

// =============================================================================
// 5. DUAL-CARD SIMULTANEOUS PRESENCE VERIFICATION (MaxTg = 2)
// =============================================================================

export async function checkDualLaunchKey(drv, uidAHex, uidBHex) {
  const norm = (s) => String(s || '').replace(/[^0-9a-fA-F]/g, '').toUpperCase();
  const a = norm(uidAHex);
  const b = norm(uidBHex);
  if (!a || !b) throw new Error('Enter both Key A UID and Key B UID');
  const targets = await drv.inListPassiveTarget(2, 0x00, new Uint8Array(0), 1200);
  const present = targets.map((t) => fmtHexCompact(t.uid));
  const hasA = present.includes(a);
  const hasB = present.includes(b);
  return {
    unlocked: hasA && hasB,
    hasA,
    hasB,
    presentUids: present,
  };
}

// =============================================================================
// 6. 13.56 MHz HARMONIC RADIO GUIDE & RHYTHM BEACON
// =============================================================================

export const HARMONIC_FREQUENCIES = [
  { n: 1, mhz: '13.560', band: 'Fundamental (22m Shortwave AM / ISM)' },
  { n: 2, mhz: '27.120', band: '2nd Harmonic (11m CB / ISM)' },
  { n: 3, mhz: '40.680', band: '3rd Harmonic (VHF Low ISM)' },
  { n: 4, mhz: '54.240', band: '4th Harmonic (6m Amateur / VHF)' },
  { n: 6, mhz: '81.360', band: '6th Harmonic (VHF Mid)' },
  { n: 7, mhz: '94.920', band: '7th Harmonic (FM Broadcast Band!)' },
  { n: 8, mhz: '108.480', band: '8th Harmonic (Airband / Upper FM)' },
];

export const RHYTHM_PATTERNS = {
  heartbeat: { name: 'Heartbeat (Lub-Dub)', seq: [1, 0, 1, 0, 0, 0, 0, 0] },
  sos: { name: 'SOS Beacon', seq: [1, 0, 1, 0, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 1, 0, 1, 0, 1, 0, 0, 0] },
  lighthouse: { name: 'Lighthouse Sweep', seq: [1, 1, 1, 0, 0, 0, 0, 0] },
  chirp: { name: 'Fast Radar Ping', seq: [1, 0, 0, 0, 1, 0, 0, 0] },
};

export async function transmitRhythmBeacon(drv, patternKey = 'heartbeat', { unitMs = 90, cycles = 2, shouldStop = () => false } = {}) {
  const pat = RHYTHM_PATTERNS[patternKey] || RHYTHM_PATTERNS.heartbeat;
  let pulses = 0;
  try {
    await drv.setRfField(false);
    for (let c = 0; c < cycles && !shouldStop(); c++) {
      for (const step of pat.seq) {
        if (shouldStop()) break;
        await drv.setRfField(step === 1);
        if (step === 1) pulses++;
        await sleep(unitMs);
      }
    }
  } finally {
    await drv.setRfField(true).catch(() => {});
  }
  return { pattern: pat.name, pulses, cycles };
}

// =============================================================================
// 7. TAG UID WEBHOOK ENGINE HELPERS (GET {tag_data} / POST Full Tag JSON)
// =============================================================================

export function normalizeHookUid(uidStr) {
  const s = String(uidStr || '').trim();
  if (s === '*') return '*';
  return s.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
}

export function buildTagHookRequest(hook, tagData) {
  const method = String(hook.method || 'POST').toUpperCase() === 'GET' ? 'GET' : 'POST';
  const rawUrl = String(hook.url || '').trim();
  if (!rawUrl) throw new Error('Webhook URL is empty');
  const jsonStr = JSON.stringify(tagData || {});
  if (method === 'GET') {
    const uidCompact = normalizeHookUid(tagData?.uid_compact || tagData?.uid || '');
    const finalUrl = rawUrl
      .replace(/\{tag_data\}/g, encodeURIComponent(jsonStr))
      .replace(/\{uid\}/g, encodeURIComponent(uidCompact));
    return {
      url: finalUrl,
      options: { method: 'GET' },
    };
  }
  return {
    url: rawUrl,
    options: {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: jsonStr,
    },
  };
}

export function sortTagHooks(hooks, sortBy = 'url', sortDir = 'asc') {
  const dir = sortDir === 'desc' ? -1 : 1;
  return [...(hooks || [])].sort((a, b) => {
    const av = String(a?.[sortBy] ?? '').toLowerCase();
    const bv = String(b?.[sortBy] ?? '').toLowerCase();
    return av.localeCompare(bv) * dir;
  });
}

export function serializeHooksConfig(hooks) {
  return JSON.stringify({
    format: 'field532-hooks-v1',
    exported_at: new Date().toISOString(),
    hooks: (hooks || []).map((h) => ({
      id: h.id || `hk_${Math.random().toString(36).slice(2, 9)}`,
      uid: normalizeHookUid(h.uid),
      label: String(h.label || '').trim(),
      method: String(h.method || 'POST').toUpperCase() === 'GET' ? 'GET' : 'POST',
      url: String(h.url || '').trim(),
      enabled: h.enabled !== false,
    })),
  }, null, 2);
}

export function parseHooksConfig(jsonText) {
  const parsed = JSON.parse(String(jsonText || ''));
  const arr = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.hooks) ? parsed.hooks : null);
  if (!arr) throw new Error('Invalid hooks config file (expected JSON array or { hooks: [...] })');
  const out = [];
  for (const item of arr) {
    const uid = normalizeHookUid(item?.uid);
    const url = String(item?.url || '').trim();
    if (!uid || !url) continue;
    out.push({
      id: String(item.id || `hk_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`),
      uid,
      label: String(item.label || '').trim(),
      method: String(item.method || 'POST').toUpperCase() === 'GET' ? 'GET' : 'POST',
      url,
      enabled: item.enabled !== false,
      lastFiredAt: '',
      lastStatus: '',
    });
  }
  return out;
}
