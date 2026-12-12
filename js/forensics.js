// Field532 Peak Contactless Forensics Scanner (Read-Only Silicon, Timing, Crypto & Applet Forensics)
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import {
  fmtHex, fmtHexCompact, parseHex, concatBytes,
  MIFARE_CMD_AUTH_A, MIFARE_CMD_READ, NTAG_CMD_GET_VERSION, NTAG_CMD_READ_SIG, NTAG_PROFILES,
} from './constants.js';
import { PN532Error } from './pn532.js';
import { unlockGen1aMagic } from './ciuhacks.js';
import { verifyNxpOriginalitySignature } from './crypto_extra.js';
import { inspectDesfire } from './desfire.js';
import { inspectEmvPpse } from './iso7816.js';
import { inspectSecurityCardDeep } from './security_cards.js';
import { detectHiddenTrailingData, isBlankSignaturePadding } from './tags.js';
import { parseMifareBlock0, computeMadCrc8 } from './mifare_tools.js';

export const ISO7816_6_MANUFACTURERS = {
  0x01: 'Motorola',
  0x02: 'STMicroelectronics',
  0x03: 'Hitachi',
  0x04: 'NXP Semiconductors',
  0x05: 'Infineon Technologies',
  0x06: 'Cylink',
  0x07: 'Texas Instruments',
  0x08: 'Fujitsu',
  0x09: 'Matsushita / Panasonic',
  0x0A: 'NEC',
  0x0B: 'Oki Electric',
  0x0C: 'Toshiba',
  0x0D: 'Mitsubishi Electric',
  0x0E: 'Samsung Electronics',
  0x0F: 'Hynix',
  0x16: 'EM Microelectronic',
  0x1D: 'Fudan Microelectronics (FM11RF08/FM1208 - Common Clone Silicon)',
  0x2B: 'Sony (FeliCa)',
  0x44: 'Broadcom',
  0x50: 'LEGIC Identsystems',
};

const EXTRA_FORENSIC_AIDS = [
  { name: 'NFC Forum Type 4 NDEF', aid: 'D2760000850101' },
  { name: 'YubiKey OTP', aid: 'A000000527200101' },
  { name: 'YubiKey OATH', aid: 'A0000005272101' },
  { name: 'Apple HomeKey / Express Access', aid: 'A00000085801010100000001' },
  { name: 'Calypso Transit (1TIC.ICA)', aid: '315449432E494341' },
];

function decodeSakBits(sak) {
  const flags = [];
  if (sak & 0x04) flags.push('UID Incomplete (Cascade)');
  if (sak & 0x20) flags.push('ISO 14443-4 Compliant (APDU/Smartcard)');
  if (sak & 0x40) flags.push('ISO 18092 NFC-DEP (P2P)');
  if (sak === 0x00) flags.push('Type 2 (NTAG / MIFARE Ultralight)');
  if (sak === 0x08) flags.push('MIFARE Classic 1K');
  if (sak === 0x18) flags.push('MIFARE Classic 4K');
  if (sak === 0x09) flags.push('MIFARE Mini');
  if (sak === 0x88) flags.push('Infineon MIFARE Classic 1K');
  return flags;
}

/**
 * Run a comprehensive, strictly read-only multi-layer forensic analysis on any tag, card,
 * hardware security key, smartphone HCE wallet, or ePassport on the PN532.
 */
export async function runDeepTagForensics(drv) {
  const startedAt = new Date().toISOString();
  const evidence = [];
  const anomalies = [];
  const applets = [];

  // 1. Multi-sample RF activation timing & UID stability/randomness profile
  const pollTimes = [];
  const uidsSeen = [];
  let primary = null;

  for (let i = 0; i < 3; i++) {
    const t0 = performance.now();
    let tgs = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 600);
    if (!tgs.length && i === 0) {
      for (const brTy of [0x03, 0x01, 0x02, 0x04]) {
        tgs = await drv.inListPassiveTarget(1, brTy, new Uint8Array(0), 350).catch(() => []);
        if (tgs.length) break;
      }
    }
    const elapsed = Math.round((performance.now() - t0) * 10) / 10;
    if (tgs.length) {
      pollTimes.push(elapsed);
      uidsSeen.push(fmtHexCompact(tgs[0].uid));
      if (!primary) primary = tgs[0];
    }
    if (primary && primary.protocol !== 'ISO14443-A') break;
  }

  if (!primary) throw new PN532Error('No contactless target detected for forensic scan');

  const uidBytes = primary.uid || new Uint8Array(0);
  const uidCompact = fmtHexCompact(uidBytes);
  const sak = primary.sak ?? 0;
  const sakHex = `0x${sak.toString(16).toUpperCase().padStart(2, '0')}`;
  const atqaHex = fmtHex(primary.atqa || new Uint8Array(0));

  const minMs = Math.min(...pollTimes);
  const maxMs = Math.max(...pollTimes);
  const avgMs = Math.round((pollTimes.reduce((a, b) => a + b, 0) / pollTimes.length) * 10) / 10;
  const jitterMs = Math.round((maxMs - minMs) * 10) / 10;

  const uniqueUids = Array.from(new Set(uidsSeen));
  const rotatingUid = uniqueUids.length > 1;
  const randomUidPrefix = uidBytes.length === 4 && uidBytes[0] === 0x08;
  const manufacturer = uidBytes.length === 7
    ? (ISO7816_6_MANUFACTURERS[uidBytes[0]] || `Unknown Manufacturer (0x${uidBytes[0].toString(16).toUpperCase().padStart(2, '0')})`)
    : (primary.protocol.startsWith('FeliCa') ? 'Sony / FeliCa (JIS X 6319-4)' : '4-Byte UID (Non-Unique / Legacy / Random)');

  evidence.push(`Protocol: ${primary.protocol}, ATQA=${atqaHex || '-'}, SAK=${sakHex} (${decodeSakBits(sak).join('; ') || 'Other'})`);
  evidence.push(`RF Activation Timing: avg=${avgMs}ms (min=${minMs}ms, max=${maxMs}ms, jitter=${jitterMs}ms)`);
  evidence.push(`UID Analysis: ${fmtHex(uidBytes)} (${uidBytes.length}B) | ${manufacturer}`);

  if (rotatingUid) {
    anomalies.push(`Rotating / Random UID detected across polls (${uniqueUids.join(' -> ')}) - hallmark of iPhone/Android HCE, Privacy Card, or ePassport`);
  } else if (randomUidPrefix) {
    anomalies.push('4-byte UID starts with 0x08 (ISO 14443-3 Random UID indicator - typical of Phone HCE / Card Emulation)');
  }
  if (uidBytes.length === 7 && uidBytes[0] === 0x1D) {
    anomalies.push('UID manufacturer byte 0x1D = Fudan Microelectronics (common compatible/clone silicon)');
  }

  let desfire = null;
  let emv = null;
  let securityCard = null;
  let hiddenData = null;
  let nxpSigVerified = null;
  let gen1aBackdoor = false;

  // 2. Type 2 Silicon & Clone Forensics (SAK == 0x00)
  if (primary.protocol === 'ISO14443-A' && sak === 0x00) {
    // GET_VERSION (0x60)
    let gvData = null;
    try {
      const gv = await drv.inDataExchange(primary.tg, new Uint8Array([NTAG_CMD_GET_VERSION]), 600);
      if (gv.status === 0 && gv.data.length >= 8) {
        gvData = gv.data.slice(0, 8);
        const vName = ISO7816_6_MANUFACTURERS[gvData[1]] || `0x${gvData[1].toString(16).toUpperCase()}`;
        evidence.push(`GET_VERSION (0x60): ${fmtHex(gvData)} (Vendor=${vName}, ProdType=0x${gvData[2].toString(16)}, Storage=0x${gvData[6].toString(16)})`);
      } else {
        anomalies.push('GET_VERSION (0x60) unsupported (normal on older Ultralight/NTAG203, but also a common NTAG21x clone trait)');
      }
    } catch {}

    // NXP Originality Signature ECDSA secp128r1 (0x3C)
    try {
      const sig = await drv.inDataExchange(primary.tg, new Uint8Array([NTAG_CMD_READ_SIG, 0x00]), 600);
      if (sig.status === 0 && sig.data.length >= 32) {
        const sigLen = sig.data.length >= 48 ? 48 : 32;
        const sigSlice = sig.data.slice(0, sigLen);
        if (isBlankSignaturePadding(sigSlice)) {
          evidence.push(`NXP ECDSA Signature (0x3C, ${sigLen}B): Blank padding (all 0x00 / 0xFF; unpopulated)`);
        } else {
          const v = verifyNxpOriginalitySignature(uidBytes, sigSlice);
          nxpSigVerified = v.verified;
          if (v.verified) {
            evidence.push(`NXP ECDSA ${v.curve || 'secp128r1'} Signature (0x3C, ${sigLen}B): VERIFIED GENUINE (${v.keyName})`);
          } else {
            anomalies.push(`NXP ECDSA Signature (0x3C, ${sigLen}B) FAILED verification against published NXP public keys (likely clone or custom silicon)`);
          }
        }
      }
    } catch {}

    // Read header + CC + sample user memory to check CC consistency & hidden post-0xFE data
    try {
      const hdr = await drv.inDataExchange(primary.tg, new Uint8Array([MIFARE_CMD_READ, 0]), 600);
      if (hdr.status === 0 && hdr.data.length >= 16) {
        const cc = hdr.data.slice(12, 16);
        const profile = Object.values(NTAG_PROFILES).find((p) => p.ccSize === cc[2]) || NTAG_PROFILES.NTAG215;
        evidence.push(`Capability Container (Page 3): ${fmtHex(cc)} (Estimated ${profile.userBytes}B user capacity)`);
        // Check first 64 user pages (up to 256B) for post-0xFE hidden data
        const chunks = [];
        const endP = Math.min(profile.userEnd, profile.userStart + 63);
        for (let p = profile.userStart; p <= endP; p += 4) {
          const rd = await drv.inDataExchange(primary.tg, new Uint8Array([MIFARE_CMD_READ, p]), 400);
          if (rd.status !== 0 || rd.data.length < 16) break;
          chunks.push(rd.data.slice(0, 16));
        }
        if (chunks.length && cc[0] === 0xE1) {
          hiddenData = detectHiddenTrailingData(concatBytes(...chunks));
          if (hiddenData && hiddenData.detected) {
            anomalies.push(hiddenData.hasStegoVault
              ? (hiddenData.vaultEncrypted
                ? `Hidden Field532 AES-128 Stego Vault (0xF532) detected after 0xFE at byte offset ${hiddenData.startByte}!`
                : `Hidden Field532 Unencrypted Stego Vault (0xF533) detected after 0xFE at byte offset ${hiddenData.startByte}!`)
              : `Hidden non-zero trailing data (${hiddenData.totalBytes}B) detected after 0xFE NDEF terminator!`);
          }
        }
      }
    } catch {}

    // Probe NTAG 213 TT Tamper Loop (0xA4)
    try {
      const tt = await drv.inDataExchange(primary.tg, new Uint8Array([0xA4, 0x00]), 400);
      if (tt.status === 0 && tt.data.length >= 1) {
        const intact = tt.data[tt.data.length - 1] === 0x00;
        evidence.push(`NTAG 213 TT Tamper Loop (0xA4): ${intact ? 'INTACT (Closed)' : 'OPEN / BROKEN'}`);
      }
    } catch {}

    // Probe Ultralight EV1 Tearing Flag (0x3E)
    try {
      const te = await drv.inDataExchange(primary.tg, new Uint8Array([0x3E, 0x00]), 400);
      if (te.status === 0 && te.data.length >= 1) {
        evidence.push(`Ultralight EV1 Tearing Flag #0 (0x3E): 0x${te.data[0].toString(16).toUpperCase().padStart(2, '0')}`);
      }
    } catch {}

    // Probe Ultralight C 3DES challenge (0x1A)
    try {
      const ulc = await drv.inDataExchange(primary.tg, new Uint8Array([0x1A, 0x00]), 400);
      if (ulc.status === 0 && ulc.data.length >= 9 && ulc.data[0] === 0xAF) {
        evidence.push('MIFARE Ultralight C 3DES (0x1A): Responded with 8-byte RndB challenge');
      }
    } catch {}
  }

  // 3. MIFARE Classic Forensics (SAK 0x08, 0x18, 0x09, 0x28, 0x88)
  if (primary.protocol === 'ISO14443-A' && [0x08, 0x18, 0x09, 0x28, 0x88].includes(sak)) {
    // Check Block 0 via well-known Sector 0 keys (read-only), re-selecting card on failed auth (HALT recovery)
    const uid4 = uidBytes.length >= 4 ? uidBytes.slice(-4) : concatBytes(uidBytes, new Uint8Array(4 - uidBytes.length));
    let curTg = primary.tg;
    for (const keyHex of ['FFFFFFFFFFFF', 'A0A1A2A3A4A5', 'D3F7D3F7D3F7', '000000000000']) {
      try {
        const a = await drv.inDataExchange(curTg, concatBytes(new Uint8Array([MIFARE_CMD_AUTH_A, 0]), parseHex(keyHex), uid4), 500);
        if (a.status === 0) {
          evidence.push(`Sector 0 Key A unlocked with well-known key ${keyHex}${keyHex === 'A0A1A2A3A4A5' ? ' (MAD1 Formatted)' : keyHex === 'FFFFFFFFFFFF' ? ' (Factory Default)' : ''}`);
          const b0 = await drv.inDataExchange(curTg, new Uint8Array([MIFARE_CMD_READ, 0]), 500);
          if (b0.status === 0 && b0.data.length >= 16) {
            const parsed0 = parseMifareBlock0(b0.data.slice(0, 16), { uidHex: fmtHex(uidBytes) });
            if (parsed0) {
              if (!parsed0.bccValid) {
                anomalies.push(`Block 0 BCC mismatch! Byte 4 is ${parsed0.bccHex} (expected ${parsed0.expectedBccHex})`);
              } else {
                evidence.push(`Block 0 BCC Checksum: VALID (${parsed0.bccHex}) · Silicon: ${parsed0.siliconHint}`);
              }
              if (!parsed0.anticolMatch) {
                anomalies.push(`Block 0 UID (${parsed0.uidHex}) differs from anti-collision UID (${fmtHex(uidBytes)})`);
              }
            }
          }
          // Check MAD1 CRC-8 on Blocks 1 & 2
          const b1 = await drv.inDataExchange(curTg, new Uint8Array([MIFARE_CMD_READ, 1]), 500);
          const b2 = await drv.inDataExchange(curTg, new Uint8Array([MIFARE_CMD_READ, 2]), 500);
          const b3 = await drv.inDataExchange(curTg, new Uint8Array([MIFARE_CMD_READ, 3]), 500);
          if (b1.status === 0 && b2.status === 0 && b3.status === 0 && b1.data.length >= 16 && b2.data.length >= 16 && b3.data.length >= 16) {
            const gpb = b3.data[9];
            if (gpb & 0x80) {
              const madBody = concatBytes(b1.data.slice(1, 16), b2.data.slice(0, 16));
              const calcCrc = computeMadCrc8(madBody);
              const crcOk = calcCrc === b1.data[0];
              evidence.push(`MAD v${(gpb & 0x03) === 2 ? '2' : '1'} Directory: GPB=0x${gpb.toString(16).toUpperCase().padStart(2, '0')}, CRC-8=0x${b1.data[0].toString(16).toUpperCase().padStart(2, '0')} (${crcOk ? 'VALID' : `MISMATCH expected 0x${calcCrc.toString(16).toUpperCase()}`}), Publisher Sector=${b1.data[1] & 0x3F}`);
            }
          }
          break;
        }
        // Real MIFARE Classic enters HALT state on failed auth -> re-select before next key
        const re = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 400).catch(() => []);
        if (re.length) curTg = re[0].tg;
      } catch {}
    }

    // Gen1a 7-bit backdoor check (read-only unlock probe)
    try {
      const ul = await unlockGen1aMagic(drv);
      if (ul.unlocked) {
        gen1aBackdoor = true;
        anomalies.push('Gen1a Chinese Magic Card Backdoor ACTIVE (7-bit 0x40 + 0x43 returned ACK 0x0A)');
      } else {
        evidence.push('Gen1a Magic Backdoor: Not present');
      }
    } catch {}
  }

  // 4. ISO 14443-4 / Smartcard / Security Key / Payment / Passport Deep Sweep
  if ((sak & 0x20) || primary.protocol === 'ISO14443-B') {
    try { desfire = await inspectDesfire(drv, primary.tg, []); } catch {}
    if (desfire) evidence.push(`DESFire/424 Identity: ${desfire.chip} (HW ${desfire.hwVersion}, SW ${desfire.swVersion}, ${desfire.applications.length} app(s))`);

    try { emv = await inspectEmvPpse(drv, primary.tg); } catch {}
    if (emv) {
      for (const a of emv.apps) {
        applets.push({ name: a.knownName || a.label || 'EMV Payment App', aid: a.aid, category: 'EMV Payment' });
      }
    }

    try { securityCard = await inspectSecurityCardDeep(drv, primary.tg); } catch {}
    if (securityCard) {
      if (securityCard.fido2) applets.push({ name: `FIDO2/CTAP2 (${securityCard.fido2.versions.join(', ') || 'U2F'})`, aid: 'A0000006472F0001', detail: securityCard.fido2.aaguid ? `AAGUID ${securityCard.fido2.aaguid}` : '' });
      if (securityCard.openpgp) applets.push({ name: 'OpenPGP Smartcard', aid: 'D27600012401', detail: securityCard.openpgp.cardholder || '' });
      if (securityCard.piv) applets.push({ name: 'NIST PIV Smartcard', aid: 'A000000308', detail: securityCard.piv.guid ? `GUID ${securityCard.piv.guid}` : '' });
      if (securityCard.epassport) applets.push({ name: 'ICAO 9303 ePassport / eMRTD', aid: 'A0000002471001', detail: securityCard.epassport.paceSupported ? 'PACE Supported' : 'BAC / MRTD' });
    }

    for (const extra of EXTRA_FORENSIC_AIDS) {
      const aidBytes = parseHex(extra.aid);
      const apdu = concatBytes(new Uint8Array([0x00, 0xA4, 0x04, 0x00, aidBytes.length]), aidBytes, new Uint8Array([0x00]));
      try {
        const r = await drv.inDataExchange(primary.tg, apdu, 700);
        if (r.status === 0 && r.data.length >= 2 && r.data[r.data.length - 2] === 0x90 && r.data[r.data.length - 1] === 0x00) {
          applets.push({ name: extra.name, aid: extra.aid, detail: '' });
        }
      } catch {}
    }
  }

  // 5. Final Classification & Confidence Verdict
  let classification = `${primary.protocol} Contactless Target`;
  let confidence = 'Medium';

  if (securityCard && securityCard.epassport) {
    classification = 'ICAO 9303 ePassport / National ID (eMRTD)';
    confidence = 'High';
  } else if (securityCard && (securityCard.fido2 || securityCard.openpgp || securityCard.piv)) {
    classification = 'Cryptographic Hardware Security Key (YubiKey / FIDO2 / PIV / OpenPGP)';
    confidence = 'High';
  } else if (emv && (rotatingUid || randomUidPrefix || avgMs > 22)) {
    classification = 'Smartphone Mobile Wallet (Apple Pay / Google Wallet HCE)';
    confidence = 'High';
  } else if (emv) {
    classification = 'Contactless EMV Payment Card';
    confidence = 'High';
  } else if (desfire) {
    classification = desfire.chip;
    confidence = 'High';
  } else if (gen1aBackdoor) {
    classification = 'Gen1a Chinese Magic MIFARE Classic Clone';
    confidence = 'High';
  } else if (nxpSigVerified === true) {
    classification = 'Genuine NXP Type 2 Passive Silicon (ECDSA Verified)';
    confidence = 'High';
  } else if (nxpSigVerified === false) {
    classification = 'Compatible / Clone Type 2 Tag (Unverified Signature)';
    confidence = 'High';
  } else if (rotatingUid || (randomUidPrefix && avgMs > 20)) {
    classification = 'Active Phone HCE / Emulator (Random UID + High Latency)';
    confidence = 'Medium-High';
  }

  return {
    timestamp: startedAt,
    classification,
    confidence,
    uid: fmtHex(uidBytes),
    uidCompact,
    protocol: primary.protocol,
    atqa: atqaHex,
    sak: sakHex,
    manufacturer,
    timing: { avgMs, minMs, maxMs, jitterMs, samples: pollTimes.length },
    rotatingUid,
    nxpSigVerified,
    gen1aBackdoor,
    applets,
    evidence,
    anomalies,
    desfire,
    emv,
    securityCard,
    hiddenData,
  };
}

export function formatForensicsReport(r) {
  const lines = [
    '============================================================',
    ' Field532 - Deep Contactless Forensics Report (Read-Only)',
    '============================================================',
    `Timestamp      : ${r.timestamp}`,
    `Classification : ${r.classification} (Confidence: ${r.confidence})`,
    `UID / Serial   : ${r.uid} (${r.manufacturer})`,
    `Protocol       : ${r.protocol} | ATQA=${r.atqa || '-'} | SAK=${r.sak}`,
    `Timing Profile : avg ${r.timing.avgMs}ms (min ${r.timing.minMs}ms, max ${r.timing.maxMs}ms, jitter ${r.timing.jitterMs}ms)`,
    '------------------------------------------------------------',
    'Detected Applets:',
  ];
  if (!r.applets.length) lines.push('  (none)');
  for (const a of r.applets) lines.push(`  - ${a.name} [${a.aid}] ${a.detail || ''}`.trimEnd());
  lines.push('Evidence:');
  for (const e of r.evidence) lines.push(`  * ${e}`);
  lines.push('Anomalies / Security Findings:');
  if (!r.anomalies.length) lines.push('  (none detected)');
  for (const a of r.anomalies) lines.push(`  ! ${a}`);
  lines.push('============================================================');
  return lines.join('\n') + '\n';
}
