// Safe Comprehensive PN532 Hardware Self-Test & Diagnostic Report Generator
// Tests every PN532 subsystem safely without writing to any tag or disrupting serial/GPIO state.
// Field532 | Created by Adam Risi <ajrisi@gmail.com> | MIT License

import { fmtHex, equalBytes, CMD_TG_GET_TARGET_STATUS } from './constants.js';
import { CIU_RF_CFG } from './ciuhacks.js';

/**
 * Detailed hover documentation for each of the 12 PN532 hardware diagnostic checks
 * (what the test executes, expected healthy output, and common real-world hardware notes).
 */
export const SELF_TEST_DOCS = {
  sam_config: {
    what: 'Sends SAMConfiguration (0x14, Mode=0x01 Normal, Timeout=0x14, IRQ=0x01) to wake the PN532 out of Virtual Card / PowerDown state and configure standard host-controlled operation.',
    expected: 'Empty success response (D5 15) within ~20 ms, confirming HSU UART framing, checksums, and wake-up.',
  },
  firmware: {
    what: 'Sends GetFirmwareVersion (0x02) to read IC identifier, firmware version/revision, and supported RF protocol bitmask.',
    expected: 'IC=0x32 (PN532), FW v1.6, Support: ISO/IEC 14443-A, ISO/IEC 14443-B, ISO 18092 (FeliCa/DEP).',
  },
  diag_comm: {
    what: 'Sends Diagnose Communication Line Test (0x00, NumTst=0x00) with an 8-byte alternating bit pattern (55 AA 01 02 03 04 F0 0F) to test full-duplex UART loopback integrity.',
    expected: 'Bit-exact echo of all 8 bytes (55 AA 01 02 03 04 F0 0F). Any mismatch indicates baud drift, noise, or faulty USB-UART wiring.',
  },
  diag_rom: {
    what: 'Sends Diagnose ROM Checksum Test (0x00, NumTst=0x01). The PN532 80C51 core computes an internal checksum over its 40 KB mask ROM (~1.5-1.7 s).',
    expected: '0x00 on genuine NXP factory mask-ROM silicon. 0xFF (WARN) means the ROM checksum did not match original NXP ROM bytes - common on compatible/third-party PN532 clone silicon or patched-firmware modules and non-fatal when Comm Echo (0x00) and RAM Test (0x02) pass.',
  },
  diag_ram: {
    what: 'Sends Diagnose RAM Integrity Test (0x00, NumTst=0x02) to run a non-destructive read/write pattern test across internal SRAM.',
    expected: '0x00 (OK). Non-zero indicates faulty internal controller RAM.',
  },
  gen_status: {
    what: 'Sends GetGeneralStatus (0x04) to inspect the last controller error register, external 13.56 MHz field detector flag, active target count, and SAM status.',
    expected: 'Clean 4+ byte status frame with Err=0x00 (or prior RF error code), ExtField=0 (unless held near another reader), Targets=0.',
  },
  ciu_reg: {
    what: 'Reads CIU_RFCfg (0x6316), toggles the RX gain nibble (0x40 <-> 0x50) via WriteRegister (0x08), reads it back via ReadRegister (0x06) to verify Contactless Interface Unit bus access, and restores the exact original value.',
    expected: 'Readback matches written test byte exactly and original register value is restored cleanly.',
  },
  gpio_read: {
    what: 'Sends ReadGPIO (0x0C) to sample current logic levels of Ports P3 (P30-P35), P7 (P71-P72), and interface select pins I0/I1 without changing any pin output.',
    expected: '3 status bytes (P3, P7, I0I1). For HSU UART mode, I0=0 and I1=0.',
  },
  rf_toggle: {
    what: 'Sends RFConfiguration Item 0x01 (RF Field) to switch the 13.56 MHz carrier driver OFF (0x00) and cleanly back ON (0x01).',
    expected: 'Both RFConfiguration commands succeed cleanly with no controller reset or power brownout.',
  },
  diag_antenna: {
    what: 'Sends Diagnose Antenna Self-Test (0x00, NumTst=0x07, Threshold=0x11) to check antenna impedance/current against the PN532 internal upper/lower comparators.',
    expected: '0x00 on reference NXP antenna circuits with an empty pad. Non-zero (WARN) is normal on many breakout boards lacking calibration resistors or when metal/a tag is near the coil.',
  },
  rf_poll: {
    what: 'Sends InAutoPoll (0x60) for 1 brief sweep across Type A, Type B, FeliCa 212k, and Jewel/Topaz to verify the initiator RF analog front-end and demodulator.',
    expected: 'Clean completion returning 0 targets (empty pad) or 1+ detected tag(s) without RF timeout errors.',
  },
  tg_status: {
    what: 'Sends TgGetTargetStatus (0x8A) to verify the PN532 Card Emulation / ISO 14443-4 Target state machine responds cleanly.',
    expected: '2-byte status response (typically state=0x00 when idle/initiator mode).',
  },
};

function buildCheckTooltip(id) {
  const doc = SELF_TEST_DOCS[id];
  if (!doc) return '';
  return `Test: ${doc.what}\nExpected: ${doc.expected}`;
}

/**
 * Run a 12-point non-destructive diagnostic check on a connected PN532 controller.
 * Always restores CIU_RFCfg and RF Field state on exit.
 */
export async function runPn532SelfTest(drv, { onProgress = null } = {}) {
  const startedAt = new Date().toISOString();
  const checks = [];

  const runCheck = async (id, name, category, fn) => {
    const t0 = performance.now();
    const tooltip = buildCheckTooltip(id);
    try {
      const res = await fn();
      const ms = Math.round((performance.now() - t0) * 10) / 10;
      const entry = {
        id, name, category, tooltip,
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
        id, name, category, tooltip,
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
    const resp = await drv.diagnose(0x01, new Uint8Array(0), 3500);
    if (resp.length >= 1 && resp[0] === 0x00) {
      return { status: 'pass', detail: 'ROM checksum verified against NXP mask ROM (0x00 OK)' };
    }
    if (resp.length >= 1 && resp[0] === 0xFF) {
      return {
        status: 'warn',
        detail: 'ROM checksum mismatch (0xFF) - common on third-party/clone PN532 silicon or patched firmware; non-fatal if Comm Echo & RAM pass',
      };
    }
    return { status: 'fail', detail: `ROM test returned unexpected response ${fmtHex(resp)}` };
  });

  // 5. Diagnose: Internal RAM Test (0x00, test 0x02)
  await runCheck('diag_ram', 'Diagnose Internal RAM Test (0x02)', 'Diagnostics', async () => {
    const resp = await drv.diagnose(0x02, new Uint8Array(0), 3500);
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
    const extField = (st.externalRfField ?? st.rfFieldPresent) ? 1 : 0;
    const targets = st.nbTg ?? st.targetCount ?? 0;
    return {
      status: 'pass',
      detail: `Err=0x${errHex} (${st.lastErrorText || 'OK'}), ExtField=${extField}, Targets=${targets}, SAM=0x${samHex}`,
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
