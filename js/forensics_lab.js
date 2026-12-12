// Field532 Forensic Lab Suite: Wireshark .pcap Export, SHA-256 Sealed Evidence Bundles,
// Badge Fleet Comparative Auditor, and Air-Gap Readiness / Runtime Integrity Audit.
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, parseHex, concatBytes } from './constants.js';
import { sha256Hex } from './crypto_extra.js';

export const FIELD532_VERSION = '1.3.8';

const PCAP_CAT_CODES = {
  pn532: 0x01,
  tag: 0x02,
  ndef: 0x03,
  emulation: 0x04,
  serial: 0x05,
  system: 0x06,
};

/**
 * Build a valid libpcap v2.4 binary file (little-endian, DLT_USER0 = 147) from InteractionLog entries.
 * Each TX/RX frame is prefixed with a 4-byte Field532 header: [0xF5, 0x32, dir(0=TX,1=RX), catCode].
 * Directly openable in offline Wireshark.
 */
export function buildPcapFromLogs(entries) {
  const packets = [];
  const chronological = [...(entries || [])].reverse();
  const baseSec = Math.floor(Date.now() / 1000);
  let fallbackUsec = 0;

  for (const e of chronological) {
    const catCode = PCAP_CAT_CODES[e.category] || 0x00;
    const addFrame = (hexStr, dir) => {
      if (!hexStr) return;
      const raw = parseHex(hexStr);
      if (!raw.length) return;
      const payload = concatBytes(new Uint8Array([0xF5, 0x32, dir, catCode]), raw);
      const hdr = new Uint8Array(16);
      const dv = new DataView(hdr.buffer);
      let sec = baseSec;
      let usec = fallbackUsec;
      fallbackUsec = (fallbackUsec + 1000) % 1000000;
      if (e.ts && /^\d{2}:\d{2}:\d{2}\.\d{3}$/.test(e.ts)) {
        const [hh, mm, ssMs] = e.ts.split(':');
        const [ss, ms] = ssMs.split('.');
        const d = new Date();
        d.setHours(Number(hh), Number(mm), Number(ss), Number(ms));
        sec = Math.floor(d.getTime() / 1000);
        usec = Number(ms) * 1000;
      }
      dv.setUint32(0, sec >>> 0, true);
      dv.setUint32(4, usec >>> 0, true);
      dv.setUint32(8, payload.length >>> 0, true);
      dv.setUint32(12, payload.length >>> 0, true);
      packets.push(hdr, payload);
    };
    addFrame(e.txHex, 0x00);
    addFrame(e.rxHex, 0x01);
  }

  // Global libpcap v2.4 header (24 bytes, little-endian magic 0xA1B2C3D4, DLT_USER0 = 147)
  const globalHdr = new Uint8Array(24);
  const gdv = new DataView(globalHdr.buffer);
  gdv.setUint32(0, 0xA1B2C3D4, true);
  gdv.setUint16(4, 2, true); // major
  gdv.setUint16(6, 4, true); // minor
  gdv.setInt32(8, 0, true);  // thiszone
  gdv.setUint32(12, 0, true); // sigfigs
  gdv.setUint32(16, 65535, true); // snaplen
  gdv.setUint32(20, 147, true); // LINKTYPE_USER0
  return concatBytes(globalHdr, ...packets);
}

/**
 * Build a valid libpcap v2.4 binary file (DLT_USER0 = 147) from a parsed Proxmark3 .trace RF capture.
 * Converts 13.56 MHz carrier-cycle timestamps into microsecond pcap timestamps and tags Reader (0x00) vs Tag (0x01).
 */
export function buildPcapFromRfTrace(traceOrTag) {
  const trace = traceOrTag && traceOrTag.rf_trace ? traceOrTag.rf_trace : traceOrTag;
  const pkts = Array.isArray(trace?.packets) ? trace.packets : [];
  const baseSec = Math.floor(Date.now() / 1000);
  const firstCycles = pkts.length ? Number(pkts[0].timestampCycles || 0) : 0;
  const chunks = [];

  for (const p of pkts) {
    const raw = p.hex ? parseHex(p.hex) : new Uint8Array(0);
    if (!raw.length) continue;
    const dir = p.isResponse ? 0x01 : 0x00;
    const payload = concatBytes(new Uint8Array([0xF5, 0x32, dir, PCAP_CAT_CODES.tag]), raw);
    const relCycles = Math.max(0, Number(p.timestampCycles || 0) - firstCycles);
    const totalUsec = Math.round(relCycles / 13.56);
    const sec = (baseSec + Math.floor(totalUsec / 1000000)) >>> 0;
    const usec = (totalUsec % 1000000) >>> 0;
    const hdr = new Uint8Array(16);
    const dv = new DataView(hdr.buffer);
    dv.setUint32(0, sec, true);
    dv.setUint32(4, usec, true);
    dv.setUint32(8, payload.length >>> 0, true);
    dv.setUint32(12, payload.length >>> 0, true);
    chunks.push(hdr, payload);
  }

  const globalHdr = new Uint8Array(24);
  const gdv = new DataView(globalHdr.buffer);
  gdv.setUint32(0, 0xA1B2C3D4, true);
  gdv.setUint16(4, 2, true);
  gdv.setUint16(6, 4, true);
  gdv.setInt32(8, 0, true);
  gdv.setUint32(12, 0, true);
  gdv.setUint32(16, 65535, true);
  gdv.setUint32(20, 147, true);
  return concatBytes(globalHdr, ...chunks);
}

/**
 * Normalize binary TypedArray / ArrayBuffer views into spaced uppercase hex strings
 * so in-memory objects and JSON.stringify() files hash and serialize identically.
 */
function _normalizeForSeal(val) {
  if (val === undefined) return undefined;
  if (val === null || typeof val !== 'object') return val;
  if (val instanceof Uint8Array) return fmtHex(val);
  if (ArrayBuffer.isView(val) && val.buffer) {
    return fmtHex(new Uint8Array(val.buffer, val.byteOffset, val.byteLength));
  }
  if (val instanceof ArrayBuffer) return fmtHex(new Uint8Array(val));
  if (Array.isArray(val)) return val.map((v) => (v === undefined ? null : _normalizeForSeal(v)));
  const out = {};
  for (const k of Object.keys(val)) {
    if (val[k] !== undefined) out[k] = _normalizeForSeal(val[k]);
  }
  return out;
}

/**
 * Deterministic JSON serialization (recursive sorted keys) so SHA-256 seals verify identically anywhere.
 */
function canonicalJson(val) {
  if (val === undefined) return 'null';
  if (val === null || typeof val !== 'object') return JSON.stringify(val);
  if (val instanceof Uint8Array) return JSON.stringify(fmtHex(val));
  if (ArrayBuffer.isView(val) && val.buffer) {
    return JSON.stringify(fmtHex(new Uint8Array(val.buffer, val.byteOffset, val.byteLength)));
  }
  if (val instanceof ArrayBuffer) return JSON.stringify(fmtHex(new Uint8Array(val)));
  if (Array.isArray(val)) return '[' + val.map((v) => (v === undefined ? 'null' : canonicalJson(v))).join(',') + ']';
  const keys = Object.keys(val).filter((k) => val[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(val[k])).join(',') + '}';
}

/**
 * Build a tamper-evident SHA-256 Sealed Forensic Case Evidence Bundle.
 */
export function buildSealedEvidenceBundle({
  caseId = '',
  analyst = '',
  notes = '',
  deviceInfo = null,
  selfTestReport = null,
  fleetTags = [],
  forensicsReport = null,
  honeypotSessions = [],
  logs = [],
} = {}) {
  const payload = {
    case_meta: {
      case_id: caseId || `CASE-${new Date().toISOString().slice(0, 10)}`,
      analyst: analyst || 'Lab Analyst',
      notes: notes || '',
      created_utc: new Date().toISOString(),
      tool: 'Field532',
      version: FIELD532_VERSION,
    },
    device_info: _normalizeForSeal(deviceInfo || null),
    self_test_report: _normalizeForSeal(selfTestReport || null),
    fleet_tags: _normalizeForSeal(fleetTags || []),
    forensics_report: _normalizeForSeal(forensicsReport || null),
    honeypot_sessions: _normalizeForSeal(honeypotSessions || []),
    activity_logs: _normalizeForSeal(logs || []),
  };

  const artifactHashes = {
    fleet_tags_sha256: sha256Hex(canonicalJson(payload.fleet_tags)),
    forensics_report_sha256: sha256Hex(canonicalJson(payload.forensics_report)),
    honeypot_sessions_sha256: sha256Hex(canonicalJson(payload.honeypot_sessions)),
    activity_logs_sha256: sha256Hex(canonicalJson(payload.activity_logs)),
  };
  const payloadSha256 = sha256Hex(canonicalJson(payload));

  return {
    format: 'field532-sealed-evidence-v1',
    sealed_utc: new Date().toISOString(),
    integrity: {
      algorithm: 'SHA-256',
      payload_sha256: payloadSha256,
      artifacts: artifactHashes,
    },
    payload,
  };
}

/**
 * Verify a SHA-256 Sealed Forensic Case Evidence Bundle completely offline.
 */
export function verifySealedEvidenceBundle(input) {
  const obj = typeof input === 'string' ? JSON.parse(input) : input;
  if (!obj || obj.format !== 'field532-sealed-evidence-v1' || !obj.payload || !obj.integrity) {
    throw new Error('Not a valid Field532 sealed evidence bundle (expected field532-sealed-evidence-v1)');
  }
  const computedPayload = sha256Hex(canonicalJson(obj.payload));
  const storedPayload = String(obj.integrity.payload_sha256 || '').toLowerCase();
  const payloadValid = computedPayload === storedPayload;

  const artifactChecks = {};
  const art = obj.integrity.artifacts || {};
  for (const [k, field] of [
    ['fleet_tags_sha256', 'fleet_tags'],
    ['forensics_report_sha256', 'forensics_report'],
    ['honeypot_sessions_sha256', 'honeypot_sessions'],
    ['activity_logs_sha256', 'activity_logs'],
  ]) {
    const calc = sha256Hex(canonicalJson(obj.payload[field]));
    artifactChecks[field] = { valid: calc === String(art[k] || '').toLowerCase(), sha256: calc };
  }

  return {
    valid: payloadValid && Object.values(artifactChecks).every((a) => a.valid),
    caseId: obj.payload.case_meta?.case_id || '-',
    analyst: obj.payload.case_meta?.analyst || '-',
    sealedUtc: obj.sealed_utc || '-',
    computedSha256: computedPayload,
    storedSha256: storedPayload,
    tagCount: (obj.payload.fleet_tags || []).length,
    logCount: (obj.payload.activity_logs || []).length,
    honeypotCount: (obj.payload.honeypot_sessions || []).length,
    artifactChecks,
    bundle: obj,
  };
}

/**
 * Run automated comparative security audit across a fleet of scanned badges/tags.
 */
export function analyzeBadgeFleet(fleetItems) {
  const items = fleetItems || [];
  const uidCounts = new Map();
  const chipCounts = new Map();
  const siliconCounts = new Map();
  const mifareKeyUsage = new Map(); // keyHex -> Set(card indices)
  const desfireAidUsage = new Map();
  let cardsWithFactoryDefaults = 0;
  let cardsWithHiddenData = 0;
  let cardsWithMifareClassic = 0;

  items.forEach((entry, idx) => {
    const t = entry.tag || entry;
    const uid = t.uid || '(no UID)';
    uidCounts.set(uid, (uidCounts.get(uid) || 0) + 1);
    const chip = t.chip || 'Unknown';
    chipCounts.set(chip, (chipCounts.get(chip) || 0) + 1);

    if (t.hidden_data && t.hidden_data.detected) cardsWithHiddenData++;

    if (t.mifare) {
      cardsWithMifareClassic++;
      const sil = t.mifare.block0?.siliconHint || 'Unknown MIFARE Silicon';
      siliconCounts.set(sil, (siliconCounts.get(sil) || 0) + 1);
      if (t.mifare.factory_default_sectors > 0) cardsWithFactoryDefaults++;
      for (const kf of (t.mifare.keys_found || [])) {
        if (!mifareKeyUsage.has(kf.key)) mifareKeyUsage.set(kf.key, new Set());
        mifareKeyUsage.get(kf.key).add(idx);
      }
    } else if (t.signature_verified === true) {
      siliconCounts.set('Genuine NXP Silicon (ECDSA Verified)', (siliconCounts.get('Genuine NXP Silicon (ECDSA Verified)') || 0) + 1);
    }

    if (t.desfire && Array.isArray(t.desfire.applications)) {
      for (const app of t.desfire.applications) {
        desfireAidUsage.set(app.aid, (desfireAidUsage.get(app.aid) || 0) + 1);
      }
    }
  });

  const duplicateUids = Array.from(uidCounts.entries()).filter(([, c]) => c > 1).map(([uid, count]) => ({ uid, count }));
  const sharedKeys = Array.from(mifareKeyUsage.entries())
    .filter(([, set]) => set.size > 1)
    .map(([key, set]) => ({ key, cardCount: set.size }));

  const findings = [];
  if (duplicateUids.length) {
    findings.push(`DUPLICATE UID ALERT: ${duplicateUids.map((d) => `${d.uid} (x${d.count})`).join(', ')} - possible cloned cards or repeated scan.`);
  }
  if (cardsWithFactoryDefaults > 0) {
    findings.push(`EXPOSURE: ${cardsWithFactoryDefaults}/${cardsWithMifareClassic} MIFARE Classic card(s) still contain factory-default FFFFFFFFFFFF sectors.`);
  }
  if (sharedKeys.length) {
    findings.push(`SHARED STATIC KEYS: ${sharedKeys.map((k) => `${k.key} on ${k.cardCount} cards`).join(', ')} (not UID-diversified).`);
  } else if (cardsWithMifareClassic >= 2) {
    findings.push('No shared non-default static keys detected across MIFARE Classic fleet (consistent with per-card / UID-diversified keys).');
  }
  if (cardsWithHiddenData > 0) {
    findings.push(`COVERT DATA: ${cardsWithHiddenData} card(s) contain hidden post-0xFE trailing bytes.`);
  }
  if (siliconCounts.size > 1) {
    findings.push(`MIXED SILICON SUPPLY CHAIN: ${siliconCounts.size} distinct silicon fingerprints detected across fleet.`);
  }

  return {
    totalCards: items.length,
    uniqueUids: uidCounts.size,
    duplicateUids,
    chips: Array.from(chipCounts.entries()).map(([chip, count]) => ({ chip, count })),
    silicon: Array.from(siliconCounts.entries()).map(([name, count]) => ({ name, count })),
    sharedKeys,
    desfireAids: Array.from(desfireAidUsage.entries()).map(([aid, count]) => ({ aid, count })),
    cardsWithFactoryDefaults,
    cardsWithHiddenData,
    findings,
  };
}

/**
 * Run a live browser Air-Gap Readiness & Runtime Integrity Self-Audit.
 * Checks online status, external resource loads, Service Worker cache, and live SHA-256 document hash.
 */
export async function runAirGapAudit() {
  const isBrowser = typeof window !== 'undefined' && typeof document !== 'undefined';
  const online = typeof navigator !== 'undefined' ? Boolean(navigator.onLine) : false;
  const protocol = isBrowser ? window.location.protocol : 'node:';
  const origin = isBrowser ? window.location.origin : 'local';

  // Inspect PerformanceResourceTiming for any third-party host contact
  const externalResources = [];
  if (isBrowser && window.performance && typeof window.performance.getEntriesByType === 'function') {
    const res = window.performance.getEntriesByType('resource') || [];
    for (const r of res) {
      try {
        const u = new URL(r.name, window.location.href);
        if (u.protocol.startsWith('http') && u.origin !== origin) {
          externalResources.push(u.href);
        }
      } catch {}
    }
  }

  // Inspect Service Worker & offline cache entries
  let swActive = false;
  let cacheNames = [];
  let cachedAssetCount = 0;
  if (isBrowser && 'serviceWorker' in navigator) {
    try {
      const reg = await navigator.serviceWorker.getRegistration();
      swActive = Boolean(reg && reg.active);
    } catch {}
  }
  if (isBrowser && typeof caches !== 'undefined') {
    try {
      cacheNames = await caches.keys();
      for (const cn of cacheNames) {
        const c = await caches.open(cn);
        const ks = await c.keys();
        cachedAssetCount += ks.length;
      }
    } catch {}
  }

  // Compute live SHA-256 fingerprint of the loaded SPA HTML/scripts
  const docSource = isBrowser ? (document.documentElement?.outerHTML || '') : '';
  const runtimeSha256 = sha256Hex(docSource.slice(0, 2000000));
  const zeroExternal = externalResources.length === 0;
  const isStandaloneFile = protocol === 'file:';

  return {
    checkedUtc: new Date().toISOString(),
    version: FIELD532_VERSION,
    online,
    protocol,
    isStandaloneFile,
    zeroExternal,
    externalResources,
    swActive,
    cacheNames,
    cachedAssetCount,
    runtimeSha256,
    airGapPass: zeroExternal && (isStandaloneFile || swActive || !online),
    verdict: !zeroExternal
      ? `FAIL: ${externalResources.length} external resource(s) detected`
      : (!online ? 'PASS: Air-Gapped (Offline, 0 External Requests)' : (isStandaloneFile ? 'PASS: Standalone Local File (0 External Requests)' : (swActive ? `PASS: Offline-Ready PWA (${cachedAssetCount} cached assets, 0 External Requests)` : 'OK: Local Origin (0 External Requests)'))),
  };
}
