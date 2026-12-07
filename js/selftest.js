// Safe Comprehensive PN532 Hardware Self-Test & Diagnostic Report Generator
// Tests every PN532 subsystem safely without writing to any tag or disrupting serial/GPIO state.
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, equalBytes, CMD_TG_GET_TARGET_STATUS } from './constants.js';
import { CIU_RF_CFG } from './ciuhacks.js';

/**
 * Run a 12-point non-destructive diagnostic check on a connected PN532 controller.
 * Always restores CIU_RFCfg and RF Field state on exit.
 */
export async function runPn532SelfTest(drv, { onProgress = null } = {}) {
  const startedAt = new Date().toISOString();
  const checks = [];

  const runCheck = async (id, name, category, fn) => {
    const t0 = performance.now();
    try {
      const res = await fn();
      const ms = Math.round((performance.now() - t0) * 10) / 10;
      const entry = {
        id, name, category,
        status: res.status || 'pass', // 'pass' | 'warn' | 'fail'
        detail: res.detail || 'OK',
        ms,
      };
      checks.push(entry);
      if (onProgress) onProgress(entry, checks.length);
      return entry;
    } catch (e) {
      const ms = Math.round((performance.now() - t0) * 10) / 10;
      const entry = {
        id, name, category,
        status: 'fail',
        detail: e.message || String(e),
        ms,
      };
      checks.push(entry);
      if (onProgress) onProgress(entry, checks.length);
      return entry;
    }
  };

  let firmware = null;

  // 1. SAMConfiguration (Normal Mode)
  await runCheck('sam_config', 'SAMConfiguration (0x14)', 'Serial & Core', async () => {
    await drv.samConfiguration(0x01, 0x14, 0x01);
    return { status: 'pass', detail: 'Normal mode configured (IRQ enabled)' };
  });

  // 2. GetFirmwareVersion (0x02)
  await runCheck('firmware', 'Firmware & IC Identity (0x02)', 'Serial & Core', async () => {
    firmware = await drv.getFirmwareVersion();
    const okIc = firmware.ic === 0x32;
    return {
      status: okIc ? 'pass' : 'warn',
      detail: `${firmware.icName} (IC=0x${firmware.ic.toString(16).toUpperCase()}), FW v${firmware.firmware}, Support: ${(firmware.protocols || []).join(', ')}`,
    };
  });

  // 3. Diagnose: Communication Line Echo (0x00, test 0x00)
  await runCheck('diag_comm', 'Diagnose Comm Line Echo (0x00)', 'Diagnostics', async () => {
    const pattern = new Uint8Array([0x55, 0xAA, 0x01, 0x02, 0x03, 0x04, 0xF0, 0x0F]);
    const resp = await drv.diagnose(0x00, pattern);
    // PN532 echoes [0x00, ...pattern]
    const echoed = resp.length === pattern.length + 1 && resp[0] === 0x00 ? resp.slice(1) : resp;
    if (!equalBytes(echoed, pattern)) {
      return { status: 'fail', detail: `Echo mismatch: sent ${fmtHex(pattern)}, got ${fmtHex(resp)}` };
    }
    return { status: 'pass', detail: `8-byte bit-exact loopback OK (${fmtHex(pattern)})` };
  });

  // 4. Diagnose: Internal ROM Checksum (0x00, test 0x01)
  await runCheck('diag_rom', 'Diagnose Internal ROM Test (0x01)', 'Diagnostics', async () => {
    const resp = await drv.diagnose(0x01);
    const ok = resp.length >= 1 && resp[0] === 0x00;
    return {
      status: ok ? 'pass' : 'fail',
      detail: ok ? 'ROM checksum verified (0x00 OK)' : `ROM test returned ${fmtHex(resp)}`,
    };
  });

  // 5. Diagnose: Internal RAM Test (0x00, test 0x02)
  await runCheck('diag_ram', 'Diagnose Internal RAM Test (0x02)', 'Diagnostics', async () => {
    const resp = await drv.diagnose(0x02);
    const ok = resp.length >= 1 && resp[0] === 0x00;
    return {
      status: ok ? 'pass' : 'fail',
      detail: ok ? 'Internal RAM integrity verified (0x00 OK)' : `RAM test returned ${fmtHex(resp)}`,
    };
  });

  // 6. GetGeneralStatus (0x04)
  await runCheck('gen_status', 'General Status Register (0x04)', 'Serial & Core', async () => {
    const st = await drv.getGeneralStatus();
    const errHex = (st.lastError ?? 0).toString(16).toUpperCase().padStart(2, '0');
    const samHex = (st.samStatus ?? 0).toString(16).toUpperCase().padStart(2, '0');
    return {
      status: 'pass',
      detail: `Err=0x${errHex} (${st.lastErrorText || 'OK'}), ExtField=${st.rfFieldPresent ? 1 : 0}, Targets=${st.targetCount ?? 0}, SAM=0x${samHex}`,
    };
  });

  // 7. CIU Register Read / Safe Write / Verify / Restore (0x06 / 0x08 on 0x6316)
  await runCheck('ciu_reg', 'CIU Register Read/Write/Restore (0x6316)', 'CIU & Registers', async () => {
    const origMap = await drv.readRegister([CIU_RF_CFG]);
    const origVal = origMap[CIU_RF_CFG] ?? 0x48;
    const testVal = (origVal & 0x8F) | ((origVal & 0x70) === 0x50 ? 0x40 : 0x50);
    try {
      await drv.writeRegister([[CIU_RF_CFG, testVal]]);
      const readbackMap = await drv.readRegister([CIU_RF_CFG]);
      const readback = readbackMap[CIU_RF_CFG];
      if (readback !== testVal) {
        return { status: 'fail', detail: `Write 0x${testVal.toString(16)} read back 0x${(readback ?? 0).toString(16)}` };
      }
      return {
        status: 'pass',
        detail: `CIU_RFCfg 0x6316 verified (orig=0x${origVal.toString(16).toUpperCase()}, test=0x${testVal.toString(16).toUpperCase()}, restored)`,
      };
    } finally {
      await drv.writeRegister([[CIU_RF_CFG, origVal]]).catch(() => {});
    }
  });

  // 8. GPIO Read-Only Check (0x0C)
  await runCheck('gpio_read', 'GPIO State Read-Only (0x0C)', 'Hardware I/O', async () => {
    const g = await drv.readGPIO();
    return {
      status: 'pass',
      detail: `P3=0x${g.p3.toString(16).toUpperCase().padStart(2, '0')}, P7=0x${g.p7.toString(16).toUpperCase().padStart(2, '0')}, I0I1=0x${g.i0i1.toString(16).toUpperCase().padStart(2, '0')}`,
    };
  });

  // 9. RF Carrier Field Toggle OFF -> ON (0x32)
  await runCheck('rf_toggle', 'RF Carrier Field Toggle (0x32)', 'RF Subsystem', async () => {
    try {
      await drv.setRfField(false);
      await drv.setRfField(true);
      return { status: 'pass', detail: 'RF carrier cycled OFF -> ON cleanly' };
    } finally {
      await drv.setRfField(true).catch(() => {});
    }
  });

  // 10. Diagnose: Antenna Self-Test (0x00, test 0x07)
  await runCheck('diag_antenna', 'Diagnose Antenna Self-Test (0x07)', 'RF Subsystem', async () => {
    // Threshold byte 0x11: low/high detection enabled (safe standard check)
    const resp = await drv.diagnose(0x07, new Uint8Array([0x11]));
    const code = resp.length ? resp[0] : 0xFF;
    if (code === 0x00) return { status: 'pass', detail: 'Antenna impedance & driver within normal bounds (0x00)' };
    return {
      status: 'warn',
      detail: `Antenna threshold flag 0x${code.toString(16).toUpperCase().padStart(2, '0')} (often normal on boards without external threshold resistor or with tag on pad)`,
    };
  });

  // 11. Multi-Protocol Initiator Poll (0x60 InAutoPoll)
  await runCheck('rf_poll', 'Multi-Protocol RF Poll (InAutoPoll 0x60)', 'RF Subsystem', async () => {
    const targets = await drv.inAutoPoll(1, 1, new Uint8Array([0x00, 0x03, 0x01, 0x04]));
    if (targets.length) {
      return {
        status: 'pass',
        detail: `Initiator RF active; detected ${targets.length} tag(s) on pad (type=0x${targets[0].type.toString(16).toUpperCase()})`,
      };
    }
    return { status: 'pass', detail: 'Initiator RF poll completed cleanly (no tag currently on pad)' };
  });

  // 12. Target / Card Emulation Subsystem Check (0x8A TgGetTargetStatus)
  await runCheck('tg_status', 'Target Emulation Engine (0x8A)', 'Emulation', async () => {
    const resp = await drv.sendCommand(CMD_TG_GET_TARGET_STATUS, new Uint8Array(0), { timeoutMs: 1000 });
    const state = resp.length ? resp[0] : 0;
    return {
      status: 'pass',
      detail: `TgGetTargetStatus responded cleanly (state=0x${state.toString(16).toUpperCase().padStart(2, '0')}, rx=${fmtHex(resp)})`,
    };
  });

  const passed = checks.filter((c) => c.status === 'pass').length;
  const warned = checks.filter((c) => c.status === 'warn').length;
  const failed = checks.filter((c) => c.status === 'fail').length;
  const verdict = failed > 0 ? 'FAIL' : warned > 0 ? 'PASS_WITH_WARNINGS' : 'PASS';
  const totalMs = Math.round(checks.reduce((acc, c) => acc + c.ms, 0) * 10) / 10;

  const report = {
    tool: 'Field532 PN532 Hardware Diagnostic',
    timestamp: startedAt,
    verdict,
    summary: { total: checks.length, passed, warned, failed, totalMs },
    firmware,
    checks,
  };

  drv.log.add(
    `PN532 Self-Test complete: ${verdict} (${passed}/${checks.length} passed, ${warned} warn, ${failed} fail, ${totalMs}ms)`,
    { level: failed > 0 ? 'error' : warned > 0 ? 'warn' : 'tag', category: 'pn532' },
  );

  return report;
}

export function formatSelfTestReport(report) {
  const lines = [
    '============================================================',
    ' Field532 - PN532 Hardware Diagnostic & Self-Test Report',
    '============================================================',
    `Timestamp : ${report.timestamp}`,
    `Verdict   : ${report.verdict}`,
    `Summary   : ${report.summary.passed}/${report.summary.total} passed, ${report.summary.warned} warnings, ${report.summary.failed} failed (${report.summary.totalMs} ms)`,
  ];
  if (report.firmware) {
    lines.push(`Device    : ${report.firmware.icName} FW v${report.firmware.firmware} (${(report.firmware.protocols || []).join(', ')})`);
  }
  lines.push('------------------------------------------------------------');
  for (const c of report.checks) {
    const tag = c.status === 'pass' ? '[PASS]' : c.status === 'warn' ? '[WARN]' : '[FAIL]';
    lines.push(`${tag} ${c.name} (${c.ms} ms)`);
    lines.push(`       ${c.detail}`);
  }
  lines.push('============================================================');
  return lines.join('\n') + '\n';
}
