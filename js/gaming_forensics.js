// =============================================================================
// Field532 Air-Gapped Gaming & Proprietary NFC Tag Classifier + Binary Forensics
// 100% Offline, Zero Copyrighted Keys - Pure Structural, Metadata & Entropy Analysis
// =============================================================================

import { concatBytes, fmtHex, fmtHexCompact, parseHex } from './constants.js';

export const AMIIBO_FIGURE_TYPES = {
  0x00: 'Figure',
  0x01: 'Card',
  0x02: 'Yarn',
  0x03: 'Band (Power-Up Band)',
  0x04: 'Wooden Block (Tsumiki)',
};

export const AMIIBO_SERIES_NAMES = {
  0x00: 'Super Smash Bros.',
  0x01: 'Super Mario',
  0x02: 'Chibi-Robo!',
  0x03: "Yoshi's Woolly World",
  0x04: 'Splatoon',
  0x05: 'Animal Crossing',
  0x06: '8-bit Mario',
  0x07: 'Skylanders',
  0x09: 'The Legend of Zelda',
  0x0A: 'Shovel Knight',
  0x0C: 'Kirby',
  0x0D: 'Pokemon',
  0x0E: 'Mario Sports Superstars',
  0x0F: 'Monster Hunter',
  0x10: 'BoxBoy!',
  0x11: 'Pikmin',
  0x12: 'Fire Emblem',
  0x13: 'Metroid',
  0x14: "Others (Dark Souls / Kellogg's)",
  0x15: 'Mega Man',
  0x16: 'Diablo',
  0x17: 'Power Pros',
  0x18: 'Monster Hunter Rise',
  0x19: 'Yu-Gi-Oh!',
  0x1A: 'Donkey Kong Bananza',
  0x1B: 'Xenoblade Chronicles 3',
  0x1C: 'My Mario (Tsumiki)',
  0x1D: 'Street Fighter 6',
  0x1E: 'Kirby Air Riders',
  0x20: 'Resident Evil',
  0x21: 'Pragmata',
  0xFF: 'Super Nintendo World',
};

const AMIIBO_VALID_DYN_LOCKS = new Set([
  '01000FBD',
  '01000FBF',
  '01000F00',
  '0100FF00',
]);

export const KIRBY_AIR_RIDERS_MACHINES = {
  '020071B8': 'Hop Star',
  '0200D540': 'Shadow Star',
  '02008BFB': 'Tank Star',
  '02004C98': 'Warp Star',
  '020093AD': 'Winged Star',
};

export function computeBinaryForensics(bytes, { suppressHighEntropyAscii = false } = {}) {
  if (!bytes || !bytes.length) {
    return {
      totalBytes: 0,
      nonZeroBytes: 0,
      fillPct: 0,
      shannonEntropy: 0,
      entropyLabel: 'Empty',
      asciiStrings: [],
    };
  }
  const freq = new Uint32Array(256);
  let nonZero = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    freq[b]++;
    if (b !== 0) nonZero++;
  }
  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    if (!freq[i]) continue;
    const p = freq[i] / bytes.length;
    entropy -= p * Math.log2(p);
  }
  const shannonEntropy = Number(entropy.toFixed(2));
  let entropyLabel = 'Empty / Zeroed';
  if (nonZero > 0) {
    if (shannonEntropy < 3.5) entropyLabel = 'Low Entropy (Plaintext / Counters / Sparse)';
    else if (shannonEntropy < 6.5) entropyLabel = 'Medium Entropy (Structured Binary)';
    else entropyLabel = 'High Entropy (Encrypted / Compressed / Random)';
  }

  // Extract printable ASCII runs (>= 4 chars), suppressed for high-entropy ciphertext when requested
  const strings = [];
  if (!(suppressHighEntropyAscii && shannonEntropy >= 6.5)) {
    const seen = new Set();
    let cur = '';
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      if (b >= 32 && b < 127) {
        cur += String.fromCharCode(b);
      } else {
        if (cur.length >= 4) {
          const trimmed = cur.trim();
          if (trimmed.length >= 4 && !seen.has(trimmed)) {
            seen.add(trimmed);
            strings.push(trimmed.slice(0, 64));
            if (strings.length >= 12) break;
          }
        }
        cur = '';
      }
    }
    if (cur.length >= 4 && strings.length < 12) {
      const trimmed = cur.trim();
      if (trimmed.length >= 4 && !seen.has(trimmed)) strings.push(trimmed.slice(0, 64));
    }
  }

  return {
    totalBytes: bytes.length,
    nonZeroBytes: nonZero,
    fillPct: Math.round((nonZero / bytes.length) * 100),
    shannonEntropy,
    entropyLabel,
    asciiStrings: strings,
  };
}

function getPageBytesMap(tag) {
  const map = new Map();
  if (!tag || !Array.isArray(tag.pages)) return map;
  for (const p of tag.pages) {
    if (typeof p.page === 'number' && p.hex) {
      try { map.set(p.page, parseHex(p.hex)); } catch {}
    }
  }
  return map;
}

function getAllUserBytes(tag) {
  if (!tag) return new Uint8Array(0);
  if (Array.isArray(tag.pages) && tag.pages.length) {
    const chunks = [];
    for (const p of tag.pages) {
      if (p.region === 'user' && p.hex) {
        try { chunks.push(parseHex(p.hex)); } catch {}
      }
    }
    return chunks.length ? concatBytes(...chunks) : new Uint8Array(0);
  }
  if (Array.isArray(tag.sectors) && tag.sectors.length) {
    const chunks = [];
    for (const s of tag.sectors) {
      if (!s.authed || !Array.isArray(s.blocks)) continue;
      for (const b of s.blocks) {
        if (!b.is_trailer && b.block > 0 && b.hex && !b.hex.includes('--')) {
          try { chunks.push(parseHex(b.hex)); } catch {}
        }
      }
    }
    return chunks.length ? concatBytes(...chunks) : new Uint8Array(0);
  }
  return new Uint8Array(0);
}

function isAllZero(b) {
  if (!b || !b.length) return true;
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false;
  return true;
}

// Returns true when user memory is completely blank or contains only standard empty NDEF TLV framing
// (e.g. 0x00 NULLs, 0x01/0x02 Lock/Memory Control TLVs, 0x03 0x00 empty NDEF, 0xFE Terminator)
function isBlankOrEmptyNdefUserArea(userBytes) {
  if (!userBytes || !userBytes.length) return true;
  let i = 0;
  while (i < userBytes.length) {
    const t = userBytes[i];
    if (t === 0x00) { i++; continue; }
    if (t === 0xFE) {
      // Terminator TLV: if all remaining bytes are 0x00, it's just an empty/erased NDEF tag
      for (let j = i + 1; j < userBytes.length; j++) {
        if (userBytes[j] !== 0x00) return false;
      }
      return true;
    }
    if ((t === 0x01 || t === 0x02) && i + 1 < userBytes.length) {
      const l = userBytes[i + 1];
      i += 2 + l;
      continue;
    }
    if (t === 0x03 && i + 1 < userBytes.length && userBytes[i + 1] === 0x00) {
      i += 2;
      continue;
    }
    return false;
  }
  return true;
}

export function classifyProprietaryTag(tag) {
  if (!tag) return null;
  const hasNdef = Array.isArray(tag.records) && tag.records.length > 0;
  const userBytes = getAllUserBytes(tag);
  const bin = computeBinaryForensics(userBytes);

  // -------------------------------------------------------------------------
  // 1. NINTENDO AMIIBO (NTAG215 v2 & NTAG I2C Plus 2K / NT3H2211 v3)
  // -------------------------------------------------------------------------
  if (tag.family === 'type2' && Array.isArray(tag.pages) && tag.pages.length >= 23) {
    const pm = getPageBytesMap(tag);
    const p2 = pm.get(2);
    const p3 = pm.get(3);
    const p21 = pm.get(21); // 0x15 Head (Character/Game/Variant/Type)
    const p22 = pm.get(22); // 0x16 Tail (Model#/Series/0x02 or 0x03)
    const p130 = pm.get(130);
    const p131 = pm.get(131);
    const p226 = pm.get(226); // 0xE2 NT3H2211 Dynamic Lock
    const p227 = pm.get(227); // 0xE3 NT3H2211 CFG0 (AUTH0)
    const p232 = pm.get(232); // 0xE8 NT3H2211 Config Regs (.. .. F8 48)
    const p233 = pm.get(233); // 0xE9 NT3H2211 Config Regs (08 01 .. ..)
    const p240 = pm.get(240); // 0xF0 NT3H2211 SRAM start (Kirby Air Riders Machine ID)

    const hasI2cRegSig = Boolean(
      (p232 && p232.length === 4 && p232[2] === 0xF8 && p232[3] === 0x48)
      || (p233 && p233.length === 4 && p233[0] === 0x08 && p233[1] === 0x01),
    );
    const isI2c2kSilicon = tag.chip === 'NTAG I2C Plus 2K' || tag.pages.length >= 512 || hasI2cRegSig;
    const isI2c2k = isI2c2kSilicon || Boolean(p22 && p22[3] === 0x03);
    const isTruncatedV3 = Boolean(!isI2c2kSilicon && p22 && p22[3] === 0x03);

    const ccCompact = p3 ? fmtHexCompact(p3) : String(tag.cc_hex || '').replace(/\s+/g, '').toUpperCase();
    const staticLockCompact = p2 && p2.length >= 4 ? fmtHexCompact(p2.slice(2, 4)) : '';
    const dynLockPage = isI2c2kSilicon ? p226 : p130;
    const cfg0Page = isI2c2kSilicon ? p227 : p131;
    const dynLockCompact = dynLockPage ? fmtHexCompact(dynLockPage) : '';
    const auth0Byte = cfg0Page && cfg0Page.length >= 4 ? cfg0Page[3] : tag.auth0;

    const ccMatch = ccCompact === 'F110FFEE';
    const lockMatch = staticLockCompact === '0FE0' && (AMIIBO_VALID_DYN_LOCKS.has(dynLockCompact) || !dynLockPage);
    const tailConstMatch = Boolean(p22 && p22.length === 4 && (p22[3] === 0x02 || p22[3] === 0x03) && (!isAllZero(p21) || !isAllZero(p22.slice(0, 3))));

    if (ccMatch || ((tag.chip === 'NTAG215' || isI2c2k) && lockMatch && tailConstMatch)) {
      const head = p21 || new Uint8Array(4);
      const tail = p22 || new Uint8Array(4);
      const id8 = concatBytes(head, tail);
      const gameSeries12 = ((head[0] << 4) | (head[1] >>> 4)) >>> 0;
      const charId16 = ((head[0] << 8) | head[1]) >>> 0;
      const charSubId4 = head[1] & 0x0F;
      const variant = head[2];
      const figType = head[3];
      const modelNum = ((tail[0] << 8) | tail[1]) >>> 0;
      const seriesId = tail[2];
      const formatByte = tail[3];
      const seriesName = AMIIBO_SERIES_NAMES[seriesId] || `Series 0x${seriesId.toString(16).toUpperCase().padStart(2, '0')}`;
      const figTypeName = AMIIBO_FIGURE_TYPES[figType] || `Type 0x${figType.toString(16).toUpperCase().padStart(2, '0')}`;
      const siliconLabel = isI2c2kSilicon
        ? `NTAG I2C Plus 2K (NT3H2211, ${tag.pages.length} pages / ${tag.pages.length * 4}B)`
        : (isTruncatedV3
          ? `${tag.chip || 'NTAG215'} container (truncated Amiibo v3 / 0x03, ${tag.pages.length} pages)`
          : `${tag.chip || 'NTAG215'} (${tag.pages.length} pages)`);
      const machineHex = p240 && !isAllZero(p240) ? fmtHexCompact(p240) : '';
      const machineName = machineHex ? (KIRBY_AIR_RIDERS_MACHINES[machineHex] || `Unknown Machine (${machineHex})`) : '';

      // Compute payload entropy over active Amiibo pages (avoiding 1KB all-zero Sector 1 dilution on I2C 2K)
      let amiiboBin;
      if (isI2c2kSilicon) {
        const activeChunks = [];
        let sector1NonZero = false;
        for (const p of tag.pages) {
          if (p.page >= 256 && p.hex) {
            try { if (!isAllZero(parseHex(p.hex))) sector1NonZero = true; } catch {}
          }
        }
        for (const p of tag.pages) {
          if (p.region === 'user' && p.hex && (sector1NonZero || (p.page >= 4 && p.page <= 145))) {
            try { activeChunks.push(parseHex(p.hex)); } catch {}
          }
        }
        amiiboBin = computeBinaryForensics(
          activeChunks.length ? concatBytes(...activeChunks) : userBytes,
          { suppressHighEntropyAscii: true },
        );
      } else {
        amiiboBin = computeBinaryForensics(userBytes, { suppressHighEntropyAscii: true });
      }

      const sigLabel = tag.signature_verified === true
        ? `Verified (${tag.signature_key_name || 'NXP'})`
        : (tag.signature_verified === false
          ? 'FAILED (Non-NXP / Clone)'
          : (tag.signature_status === 'blank_padding'
            ? 'Not present (blank padding)'
            : 'Not present in dump'));

      const details = [
        ['Platform / Publisher', isI2c2k ? 'Nintendo (Amiibo v3 - NTAG I2C Plus 2K)' : 'Nintendo (Amiibo)'],
        ['Silicon', siliconLabel],
        ['Amiibo ID (Pages 21-22)', `${fmtHexCompact(id8)} (Format 0x${formatByte.toString(16).toUpperCase().padStart(2, '0')}${formatByte === 0x03 ? ' = v3 / 2K' : ''})`],
        ['Series', `${seriesName} (0x${seriesId.toString(16).toUpperCase().padStart(2, '0')})`],
        ['Figure Type', `${figTypeName} (0x${figType.toString(16).toUpperCase().padStart(2, '0')})`],
        ['Model Number', `0x${modelNum.toString(16).toUpperCase().padStart(4, '0')} (${modelNum})`],
        ['Game / Character Code', `Game 0x${gameSeries12.toString(16).toUpperCase().padStart(3, '0')} · Char 0x${charId16.toString(16).toUpperCase().padStart(4, '0')} (Sub 0x${charSubId4.toString(16).toUpperCase()}) · Var 0x${variant.toString(16).toUpperCase().padStart(2, '0')}`],
      ];
      if (isI2c2kSilicon && machineHex) {
        details.push(['SRAM Machine ID (0xF0)', `${machineName} (${fmtHex(p240)})`]);
      }
      if (isI2c2kSilicon && p232 && p233) {
        details.push(['NT3H2211 Regs (0xE8-E9)', `${fmtHex(p232)} / ${fmtHex(p233)} (SRAM_MIRROR=0x${p232[2].toString(16).toUpperCase().padStart(2, '0')}, WDT=0x${p233[0].toString(16).toUpperCase().padStart(2, '0')}${p232[3].toString(16).toUpperCase().padStart(2, '0')})`]);
      }
      details.push(
        ['Capability Container', `${p3 ? fmtHex(p3) : tag.cc_hex} ${ccMatch ? '(Amiibo signature CC)' : ''}`],
        ['Lock Posture', `Static=${staticLockCompact || 'N/A'}${dynLockCompact ? `, Dynamic(${isI2c2kSilicon ? '0xE2' : '0x82'})=${dynLockCompact}` : ''}${auth0Byte !== null && auth0Byte !== undefined ? `, AUTH0=0x${Number(auth0Byte).toString(16).toUpperCase().padStart(2, '0')}` : ''}`],
        ['NXP Originality Sig', sigLabel],
        ['Payload Entropy', `${amiiboBin.shannonEntropy} bits/B (${amiiboBin.fillPct}% non-zero) - ${amiiboBin.entropyLabel}`],
      );

      return {
        kind: 'gaming_amiibo',
        is_gaming: true,
        platform: isI2c2k ? 'Nintendo Amiibo (NTAG I2C Plus 2K)' : 'Nintendo Amiibo',
        publisher: 'Nintendo',
        confidence: (ccMatch || hasI2cRegSig) ? 'High' : 'Medium',
        summary: `Nintendo Amiibo (${seriesName} · ${figTypeName}${machineName ? ` · ${machineName}` : ''} · ID ${fmtHexCompact(id8)})`,
        amiibo: {
          id_hex: fmtHexCompact(id8),
          head_hex: fmtHexCompact(head),
          tail_hex: fmtHexCompact(tail),
          format_version: formatByte,
          is_i2c_2k: isI2c2k,
          truncated_v3_dump: isTruncatedV3,
          machine_id_hex: machineHex,
          machine_name: machineName,
          game_series: gameSeries12,
          character_id: charId16,
          character_sub_id: charSubId4,
          variant,
          figure_type: figType,
          figure_type_name: figTypeName,
          model_number: modelNum,
          series_id: seriesId,
          series_name: seriesName,
        },
        binary: amiiboBin,
        details,
      };
    }

    // -----------------------------------------------------------------------
    // 2. LEGO DIMENSIONS (NTAG213)
    // -----------------------------------------------------------------------
    if (!hasNdef && (tag.chip === 'NTAG213' || tag.pages.length === 45)) {
      const p36 = pm.get(36);
      const p37 = pm.get(37);
      const p38 = pm.get(38);
      const p41 = pm.get(41);
      const p38Compact = p38 ? fmtHexCompact(p38) : '';
      const auth0 = p41 && p41.length >= 4 ? p41[3] : tag.auth0;
      const hasIdBlock = Boolean(p36 && p37 && (!isAllZero(p36) || !isAllZero(p37)));
      const isVehicle = p38Compact === '00010000';
      const isDimAuth0 = auth0 === 0x2B;

      if (isVehicle || (isDimAuth0 && hasIdBlock)) {
        const tagSubtype = isVehicle ? 'Vehicle / Gadget Toy Tag (Rewritable)' : 'Character Toy Tag (Fixed)';
        const idBlockHex = `${p36 ? fmtHex(p36) : '--'} ${p37 ? fmtHex(p37) : '--'}`;
        return {
          kind: 'gaming_lego_dimensions',
          is_gaming: true,
          platform: 'LEGO Dimensions',
          publisher: 'Warner Bros. / TT Games',
          confidence: (isVehicle || isDimAuth0) ? 'High' : 'Medium',
          summary: `LEGO Dimensions (${tagSubtype})`,
          lego_dimensions: {
            subtype: isVehicle ? 'vehicle_gadget' : 'character',
            subtype_label: tagSubtype,
            id_block_hex: idBlockHex,
            marker_p38_hex: p38Compact,
            auth0,
          },
          binary: bin,
          details: [
            ['Platform / Publisher', 'LEGO Dimensions (Warner Bros. / TT Games)'],
            ['Silicon', `${tag.chip || 'NTAG213'} (${tag.pages.length} pages)`],
            ['Toy Tag Role', tagSubtype],
            ['Encrypted ID (Pages 36-37)', idBlockHex],
            ['Page 38 Marker', `${p38 ? fmtHex(p38) : 'N/A'} (${isVehicle ? 'Vehicle/Gadget' : 'Character'})`],
            ['Write Lock (AUTH0)', auth0 !== null && auth0 !== undefined ? `0x${Number(auth0).toString(16).toUpperCase().padStart(2, '0')} (page ${auth0})` : 'N/A'],
            ['Payload Entropy', `${bin.shannonEntropy} bits/B (${bin.fillPct}% non-zero)`],
          ],
        };
      }
    }
  }

  // -------------------------------------------------------------------------
  // 3. DISNEY INFINITY (MIFARE CLASSIC MINI 320B / SAK 0x09)
  // -------------------------------------------------------------------------
  if (tag.family === 'mifare_classic' && !hasNdef) {
    const sakUpper = String(tag.sak || '').toUpperCase();
    const isMini = tag.chip === 'MIFARE Classic Mini' || (Array.isArray(tag.sectors) && tag.sectors.length === 5) || sakUpper === '0X09';
    if (isMini) {
      const authedCount = (tag.sectors || []).filter((s) => s.authed).length;
      const b1 = tag.sectors?.[0]?.blocks?.[1]?.hex || '';
      return {
        kind: 'gaming_disney_infinity',
        is_gaming: true,
        platform: 'Disney Infinity',
        publisher: 'Disney Interactive',
        confidence: 'High',
        summary: `Disney Infinity (MIFARE Classic Mini 320B · SAK ${tag.sak || '0x09'} · ${authedCount}/5 sectors unlocked)`,
        disney_infinity: {
          sectors_unlocked: authedCount,
          block1_hex: b1,
        },
        binary: bin,
        details: [
          ['Platform / Publisher', 'Disney Infinity (Disney Interactive)'],
          ['Silicon', `MIFARE Classic Mini (320B, 5 sectors, SAK ${tag.sak || '0x09'})`],
          ['Sectors Unlocked', `${authedCount} / 5 (UID-diversified Key A)`],
          ['Sector 0 Block 1', b1 && !b1.includes('--') ? b1 : '(Locked - requires UID-diversified key)'],
          ['Payload Entropy', `${bin.shannonEntropy} bits/B (${bin.fillPct}% non-zero) - ${bin.entropyLabel}`],
        ],
      };
    }

    // -----------------------------------------------------------------------
    // 4. SKYLANDERS (MIFARE CLASSIC 1K)
    // -----------------------------------------------------------------------
    if (Array.isArray(tag.sectors) && tag.sectors.length === 16) {
      const s0KeyA = String(tag.sectors[0]?.key_a || '').toUpperCase();
      const b1Hex = tag.sectors[0]?.blocks?.[1]?.hex || '';
      const atqaUpper = String(tag.atqa || '').replace(/\s+/g, '').toUpperCase();
      const isSkylandersKey = s0KeyA === '4B0B20107CCB';
      const isSkylandersSilicon = sakUpper === '0X81' || atqaUpper === '0F01';
      // Check dual save area (Area A: sectors 1-6, Area B: sectors 8-13)
      const areaAFill = tag.sectors.slice(1, 7).some((s) => s.authed && s.blocks.some((b) => !b.is_trailer && b.hex && !/^00(\s00)*$/.test(b.hex.trim())));
      const areaBFill = tag.sectors.slice(8, 14).some((s) => s.authed && s.blocks.some((b) => !b.is_trailer && b.hex && !/^00(\s00)*$/.test(b.hex.trim())));

      if (isSkylandersKey || isSkylandersSilicon) {
        let toyTypeStr = '(Locked)';
        let variantStr = '(Locked)';
        let toyTypeId = null;
        if (b1Hex && !b1Hex.includes('--')) {
          const b1 = parseHex(b1Hex);
          if (b1.length >= 16) {
            toyTypeId = b1[0] | (b1[1] << 8);
            const varId = b1[12] | (b1[13] << 8);
            toyTypeStr = `0x${toyTypeId.toString(16).toUpperCase().padStart(4, '0')} (${toyTypeId})`;
            variantStr = `0x${varId.toString(16).toUpperCase().padStart(4, '0')}`;
          }
        }
        const authedCount = tag.sectors.filter((s) => s.authed).length;
        return {
          kind: 'gaming_skylanders',
          is_gaming: true,
          platform: 'Skylanders',
          publisher: 'Activision / Toys for Bob',
          confidence: (isSkylandersKey || sakUpper === '0X81') ? 'High' : 'Medium',
          summary: `Skylanders (MIFARE 1K · Toy ID ${toyTypeStr} · ${authedCount}/16 sectors unlocked)`,
          skylanders: {
            toy_type_id: toyTypeId,
            variant_hex: variantStr,
            area_a_populated: areaAFill,
            area_b_populated: areaBFill,
            sectors_unlocked: authedCount,
          },
          binary: bin,
          details: [
            ['Platform / Publisher', 'Skylanders (Activision / Toys for Bob)'],
            ['Silicon', `MIFARE Classic 1K (ATQA ${tag.atqa || '00 04'}, SAK ${tag.sak || '0x08'})`],
            ['Toy Type ID (Block 1)', toyTypeStr],
            ['Variant ID (Block 1)', variantStr],
            ['Dual Save Areas', `Area A (Sec 1-6): ${areaAFill ? 'Populated' : 'Empty/Locked'} · Area B (Sec 8-13): ${areaBFill ? 'Populated' : 'Empty/Locked'}`],
            ['Sectors Unlocked', `${authedCount} / 16`],
            ['Payload Entropy', `${bin.shannonEntropy} bits/B (${bin.fillPct}% non-zero) - ${bin.entropyLabel}`],
          ],
        };
      }
    }
  }

  // -------------------------------------------------------------------------
  // 5. POKEMON RUMBLE U (TYPE 1 / TOPAZ 512)
  // -------------------------------------------------------------------------
  if (tag.family === 'type1' && !hasNdef && bin.nonZeroBytes >= 8 && !isBlankOrEmptyNdefUserArea(userBytes) && (tag.user_bytes >= 480 || String(tag.chip || '').includes('512'))) {
    return {
      kind: 'gaming_topaz512',
      is_gaming: true,
      platform: 'Type 1 Topaz 512 (e.g. Pokemon Rumble U / Transit)',
      publisher: 'Broadcom Topaz 512',
      confidence: 'Medium',
      summary: `Proprietary Topaz 512 Tag (${bin.nonZeroBytes}B non-zero, ${bin.shannonEntropy} bits/B)`,
      binary: bin,
      details: [
        ['Platform Hint', 'Topaz 512 Non-NDEF (common on Pokemon Rumble U & legacy transit)'],
        ['Silicon', `${tag.chip || 'Topaz 512'} (ISO 14443-A Type 1)`],
        ['Payload Entropy', `${bin.shannonEntropy} bits/B (${bin.fillPct}% non-zero) - ${bin.entropyLabel}`],
      ],
    };
  }

  // -------------------------------------------------------------------------
  // 6. GENERIC NON-NDEF PROPRIETARY BINARY FALLBACK
  //    Never triggers on blank tags, erased tags, or empty NDEF TLV framing (03 00 FE).
  // -------------------------------------------------------------------------
  if (!hasNdef && bin.nonZeroBytes >= 8 && !isBlankOrEmptyNdefUserArea(userBytes)) {
    const details = [
      ['Format', 'Non-NDEF Proprietary Binary Payload'],
      ['Chip / Family', `${tag.chip || 'Unknown'} (${tag.family || tag.protocol || 'NFC'})`],
      ['Non-Zero Data', `${bin.nonZeroBytes} / ${bin.totalBytes} user bytes (${bin.fillPct}% populated)`],
      ['Shannon Entropy', `${bin.shannonEntropy} bits/byte - ${bin.entropyLabel}`],
      ['Lock / Auth Posture', `${tag.locked ? 'Locked' : 'Writable'}${tag.password_protected ? ' · Password Protected' : ''}${tag.auth0 !== null && tag.auth0 !== undefined ? ` · AUTH0=${tag.auth0}` : ''}`],
    ];
    if (bin.asciiStrings.length) {
      details.push(['Printable ASCII Strings', bin.asciiStrings.slice(0, 6).join(' | ')]);
    }
    return {
      kind: 'proprietary_binary',
      is_gaming: false,
      platform: 'Non-NDEF Binary Payload',
      publisher: 'Unknown / Custom',
      confidence: 'Inferred',
      summary: `Non-NDEF Binary (${bin.nonZeroBytes}B non-zero, ${bin.shannonEntropy} bits/B - ${bin.entropyLabel})`,
      binary: bin,
      details,
    };
  }

  return null;
}
