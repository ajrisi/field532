// Field532 RF Physical-Layer Profiler: Relay-Attack Latency Profiler, 2D TX-Power vs RX-Gain
// RF Margin Shmoo Plotter, and Unattended RF Perimeter Anomaly Logger.
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, fmtHexCompact, sleep } from './constants.js';
import { CIU_RF_CFG } from './ciuhacks.js';

const PROF_CIU_CW_GSP = 0x6318;
const PROF_CIU_STATUS1 = 0x6307;

export const SHMOO_CW_LEVELS = [4, 8, 12, 18, 26, 38, 52, 63];
export const SHMOO_GAIN_LEVELS = [
  { code: 0x00, db: 18 },
  { code: 0x20, db: 23 },
  { code: 0x40, db: 33 },
  { code: 0x50, db: 38 },
  { code: 0x60, db: 43 },
  { code: 0x70, db: 48 },
];

/**
 * Compute statistical latency summary (min, p50, p95, max, mean, stddev/jitter, 8-bin histogram)
 * and classify Native Silicon vs Mobile HCE vs Relay Proxy.
 */
export function computeTimingStats(samplesMs) {
  const valid = (samplesMs || []).filter((x) => typeof x === 'number' && Number.isFinite(x) && x >= 0);
  if (!valid.length) {
    return { count: 0, minMs: 0, p50Ms: 0, p95Ms: 0, maxMs: 0, meanMs: 0, jitterMs: 0, histogram: [], verdict: 'No successful samples' };
  }
  const sorted = [...valid].sort((a, b) => a - b);
  const minMs = sorted[0];
  const maxMs = sorted[sorted.length - 1];
  const p50Ms = sorted[Math.floor((sorted.length - 1) * 0.50)];
  const p95Ms = sorted[Math.floor((sorted.length - 1) * 0.95)];
  const meanMs = valid.reduce((a, b) => a + b, 0) / valid.length;
  const variance = valid.reduce((acc, x) => acc + (x - meanMs) ** 2, 0) / valid.length;
  const jitterMs = Math.sqrt(variance);

  const bins = 8;
  const span = Math.max(1, maxMs - minMs);
  const histogram = Array.from({ length: bins }, (_, i) => ({
    lo: Number((minMs + (span * i) / bins).toFixed(1)),
    hi: Number((minMs + (span * (i + 1)) / bins).toFixed(1)),
    count: 0,
  }));
  for (const x of valid) {
    const idx = Math.min(bins - 1, Math.floor(((x - minMs) / span) * bins));
    histogram[idx].count++;
  }

  let verdict = 'Native Passive Silicon (Fast, Tight Deterministic Timing)';
  let risk = 'low';
  if (p50Ms >= 45 || minMs >= 35) {
    verdict = 'HIGH LATENCY FLOOR (>=35-45 ms): Consistent with NFC Relay Proxy or Slow Software Bridge';
    risk = 'high';
  } else if (jitterMs >= 10 || p95Ms >= 40) {
    verdict = 'ELEVATED JITTER / HCE PROFILE: Consistent with Smartphone HCE / Active Wallet Emulation';
    risk = 'medium';
  }

  return {
    count: valid.length,
    minMs: Number(minMs.toFixed(1)),
    p50Ms: Number(p50Ms.toFixed(1)),
    p95Ms: Number(p95Ms.toFixed(1)),
    maxMs: Number(maxMs.toFixed(1)),
    meanMs: Number(meanMs.toFixed(1)),
    jitterMs: Number(jitterMs.toFixed(2)),
    histogram,
    verdict,
    risk,
  };
}

/**
 * Run a multi-sample Relay-Attack & Emulation Timing Profile against a tag/card on the PN532.
 */
export async function runTimingProfiler(drv, { samples = 30, probeMode = 'poll', onProgress = null, shouldStop = null } = {}) {
  const n = Math.max(5, Math.min(100, Number(samples) || 30));
  const rtts = [];
  const uids = new Set();
  let failures = 0;

  const prevPassive = Number.isInteger(drv.passiveActivationRetries) ? drv.passiveActivationRetries : 0x20;
  let lowered = false;
  try { await drv.setMaxRetries(0x20, 0x01, 0x04); lowered = true; } catch {}

  try {
    for (let i = 0; i < n; i++) {
      if (shouldStop && shouldStop()) break;
      const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
      try {
        const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 600);
        if (!targets.length) {
          failures++;
        } else {
          const tg = targets[0];
          uids.add(fmtHexCompact(tg.uid));
          if (probeMode === 'select_ndef' && (tg.sak & 0x20)) {
            await drv.inDataExchange(tg.tg, new Uint8Array([0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00]), 600);
          } else if (probeMode === 'read_page0' && tg.sak === 0x00) {
            await drv.inDataExchange(tg.tg, new Uint8Array([0x30, 0x00]), 500);
          }
          const dt = (typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0;
          rtts.push(dt);
        }
      } catch {
        failures++;
      }
      if (typeof onProgress === 'function') {
        onProgress({ done: i + 1, total: n, ok: rtts.length, failures });
      }
    }
  } finally {
    if (lowered) await drv.setMaxRetries(0x20, 0x01, prevPassive).catch(() => {});
  }

  const stats = computeTimingStats(rtts);
  const rotatingUid = uids.size > 1;
  const out = {
    timestamp: new Date().toISOString(),
    probeMode,
    requestedSamples: n,
    failures,
    uniqueUids: Array.from(uids),
    rotatingUid,
    samplesMs: rtts.map((x) => Number(x.toFixed(1))),
    stats,
  };
  drv.log.add(
    `Timing Profiler (${rtts.length}/${n} ok): p50=${stats.p50Ms}ms, p95=${stats.p95Ms}ms, jitter=${stats.jitterMs}ms (${stats.verdict})`,
    { level: stats.risk === 'high' ? 'warn' : 'tag', category: 'tag' },
  );
  return out;
}

/**
 * 2D TX-Power (CIU_CWGsP 0x6318) x RX-Gain (CIU_RFCfg 0x6316) Operating Margin Shmoo Plotter.
 * Always saves and restores original CIU registers in finally.
 */
export async function runRfShmooPlot(drv, {
  cwLevels = SHMOO_CW_LEVELS,
  gainLevels = SHMOO_GAIN_LEVELS,
  onProgress = null,
  shouldStop = null,
} = {}) {
  const saved = await drv.readRegister([PROF_CIU_CW_GSP, CIU_RF_CFG]);
  const origCw = saved[PROF_CIU_CW_GSP] ?? 0x3F;
  const origGain = saved[CIU_RF_CFG] ?? 0x48;

  const prevPassive = Number.isInteger(drv.passiveActivationRetries) ? drv.passiveActivationRetries : 0x20;
  let lowered = false;
  try { await drv.setMaxRetries(0x20, 0x01, 0x02); lowered = true; } catch {}

  const totalCells = cwLevels.length * gainLevels.length;
  let completed = 0;
  let passCells = 0;
  let minWorkingCw = null;
  let minWorkingDb = null;
  const grid = [];

  try {
    await drv.setRfField(true);
    for (const cw of cwLevels) {
      const row = { cw, cells: [] };
      await drv.writeRegister([[PROF_CIU_CW_GSP, cw & 0x3F]]);
      for (const g of gainLevels) {
        if (shouldStop && shouldStop()) break;
        await drv.writeRegister([[CIU_RF_CFG, (origGain & 0x0F) | (g.code & 0x70)]]);
        const t0 = Date.now();
        let ok = false;
        let uid = '';
        try {
          const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 250);
          if (targets.length) {
            ok = true;
            uid = fmtHex(targets[0].uid);
            passCells++;
            if (minWorkingCw === null || cw < minWorkingCw) minWorkingCw = cw;
            if (minWorkingDb === null || g.db < minWorkingDb) minWorkingDb = g.db;
          }
        } catch {}
        const ms = Date.now() - t0;
        row.cells.push({ cw, db: g.db, code: g.code, ok, ms, uid });
        completed++;
        if (typeof onProgress === 'function') {
          onProgress({ completed, totalCells, pct: Math.round((completed / totalCells) * 100), cw, db: g.db, ok });
        }
      }
      grid.push(row);
      if (shouldStop && shouldStop()) break;
    }
  } finally {
    await drv.writeRegister([[PROF_CIU_CW_GSP, origCw], [CIU_RF_CFG, origGain]]).catch(() => {});
    if (lowered) await drv.setMaxRetries(0x20, 0x01, prevPassive).catch(() => {});
  }

  const marginPct = totalCells > 0 ? Math.round((passCells / totalCells) * 100) : 0;
  let assessment = 'No tag response across entire 2D RF envelope (strong shielding or no tag on coil).';
  if (marginPct >= 80) assessment = 'Strong RF coupling (tag activates even at low TX power and low RX gain).';
  else if (marginPct >= 40) assessment = 'Moderate RF coupling (normal card/fob or slight spacing).';
  else if (marginPct > 0) assessment = 'Marginal / Attenuated RF coupling (small micro-tag, implant, or partial Faraday attenuation).';

  const out = {
    timestamp: new Date().toISOString(),
    cwLevels,
    gainLevels,
    grid,
    passCells,
    totalCells: completed,
    marginPct,
    minWorkingCw,
    minWorkingDb,
    assessment,
  };
  drv.log.add(
    `2D RF Shmoo Plot: ${passCells}/${completed} cells PASS (${marginPct}% margin, minCW=${minWorkingCw ?? '-'}, minGain=${minWorkingDb ?? '-'}dB)`,
    { level: 'tag', category: 'pn532' },
  );
  return out;
}

/**
 * Single passive/active perimeter check sample for Unattended RF Perimeter Anomaly Logger.
 */
export async function samplePerimeterStatus(drv, { pollCard = false } = {}) {
  const gs = await drv.getGeneralStatus();
  let status1 = 0;
  try {
    const r = await drv.readRegister([PROF_CIU_STATUS1]);
    status1 = r[PROF_CIU_STATUS1] ?? 0;
  } catch {}
  const externalField = Boolean(gs.externalRfField || (status1 & 0x01));
  let cardUid = '';
  if (pollCard) {
    try {
      const targets = await drv.inListPassiveTarget(1, 0x00, new Uint8Array(0), 220);
      if (targets.length) cardUid = fmtHex(targets[0].uid);
    } catch {}
  }
  return {
    utc: new Date().toISOString(),
    externalField,
    status1Hex: `0x${status1.toString(16).toUpperCase().padStart(2, '0')}`,
    nbTg: gs.nbTg,
    cardUid,
  };
}

/**
 * Format perimeter anomaly events as CSV or JSONL for offline incident analysis.
 */
export function exportPerimeterEvents(events, format = 'csv') {
  const list = events || [];
  if (format === 'jsonl') {
    return list.map((e) => JSON.stringify(e)).join('\n') + (list.length ? '\n' : '');
  }
  const rows = ['utc,event_type,external_field,status1_hex,card_uid,detail'];
  for (const e of list) {
    const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    rows.push([esc(e.utc), esc(e.type), esc(e.externalField), esc(e.status1Hex), esc(e.cardUid), esc(e.detail)].join(','));
  }
  return rows.join('\n') + '\n';
}
