// =============================================================================
// Field532 Extensible Key Vault & Automatic Tag Decryption Framework
// 100% Air-Gapped, Pure-JS, Browser-Persisted (localStorage), Zero Embedded Keys
//
// Architecture:
//   Key providers register via `registerKeyProvider(provider)` with:
//     - id: string                   Unique provider identifier (e.g. 'amiibo_retail')
//     - label: string                Human-readable name shown in UI
//     - description: string          Short description of accepted key files
//     - acceptHint: string           Filename/size hint for file pickers
//     - canParse(bytes, filename)    Returns true if this provider recognizes the file
//     - importFile(bytes, filename, existingEntry) -> updated vault entry
//     - canApply(tag, entry)         Returns true if this provider applies to `tag`
//     - applyToTag(tag, entry)       Returns standardized UI-ready `decrypted_data`
// =============================================================================

import { fmtHex, fmtHexCompact, parseHex, concatBytes } from './constants.js';
import { sha256Hex } from './crypto_extra.js';
import { detectAmiiboKeyFile } from './tags.js';
import {
  loadAmiiboKeys,
  decryptAmiibo,
  tagBytesToField532Pages,
} from './amiibo_crypto.js';

export const KEY_VAULT_STORAGE_KEY = 'field532_key_vault_v1';

const USAGE_STATE_LABELS = {
  active_game_save: 'Active Game Save (Owner + App Data)',
  app_data_no_owner: 'App Data Only (No Registered Owner/Mii)',
  registered_no_app_data: 'Registered Owner/Mii (No Game Save)',
  factory_uninitialized: 'Factory Uninitialized (Unused)',
  reset_uninitialized: 'Reset / Cleared (Unused)',
};

const _providers = [];

/**
 * Register a pluggable key-file provider in the Field532 Key Vault framework.
 * Replaces any existing provider with the same `id`.
 */
export function registerKeyProvider(provider) {
  if (!provider || !provider.id || typeof provider.canParse !== 'function' || typeof provider.importFile !== 'function' || typeof provider.applyToTag !== 'function') {
    throw new Error('Invalid key provider: requires id, canParse, importFile, and applyToTag');
  }
  const idx = _providers.findIndex((p) => p.id === provider.id);
  if (idx >= 0) _providers[idx] = provider;
  else _providers.push(provider);
  return provider;
}

/**
 * List all registered key providers.
 */
export function getKeyProviders() {
  return _providers.slice();
}

// =============================================================================
// BUILT-IN PROVIDER 1: Nintendo Amiibo Retail Keys (160B or 80B + 80B split)
// =============================================================================

export const AMIIBO_RETAIL_PROVIDER = {
  id: 'amiibo_retail',
  label: 'Nintendo Amiibo Retail Keys',
  description: 'Decrypts & verifies NTAG215 Amiibo dumps using user-supplied key_retail.bin (160B) or unfixed-info.bin + locked-secret.bin (80B each).',
  acceptHint: 'key_retail.bin (160B) or unfixed-info.bin + locked-secret.bin (80B)',

  canParse(bytes) {
    return Boolean(detectAmiiboKeyFile(bytes));
  },

  importFile(bytes, filename = 'key_retail.bin', existingEntry = null) {
    const info = detectAmiiboKeyFile(bytes);
    if (!info) {
      throw new Error(`"${filename}" is not a recognized Amiibo retail key file (expected 160B key_retail.bin or 80B unfixed-info.bin / locked-secret.bin)`);
    }
    const now = new Date().toISOString();
    const parts = {
      unfixedHex: existingEntry?.parts?.unfixedHex || '',
      lockedHex: existingEntry?.parts?.lockedHex || '',
      unfixedFile: existingEntry?.parts?.unfixedFile || '',
      lockedFile: existingEntry?.parts?.lockedFile || '',
    };

    if (info.kind === 'amiibo_key_retail') {
      const loaded = loadAmiiboKeys(bytes);
      return {
        id: `amiibo_retail:${loaded.fingerprintSha256.slice(0, 12)}`,
        provider: 'amiibo_retail',
        label: this.label,
        complete: true,
        filenames: [filename],
        fingerprintSha256: loaded.fingerprintSha256,
        warnings: loaded.warnings || [],
        loadedAt: now,
        parts: {
          unfixedHex: fmtHexCompact(loaded.data.raw),
          lockedHex: fmtHexCompact(loaded.tag.raw),
          unfixedFile: filename,
          lockedFile: filename,
        },
      };
    }

    if (info.kind === 'amiibo_key_unfixed') {
      parts.unfixedHex = fmtHexCompact(bytes);
      parts.unfixedFile = filename;
    } else if (info.kind === 'amiibo_key_locked') {
      parts.lockedHex = fmtHexCompact(bytes);
      parts.lockedFile = filename;
    }

    const complete = Boolean(parts.unfixedHex && parts.lockedHex);
    const filenames = Array.from(new Set([parts.unfixedFile, parts.lockedFile].filter(Boolean)));

    if (complete) {
      const loaded = loadAmiiboKeys(parseHex(parts.unfixedHex), parseHex(parts.lockedHex));
      return {
        id: `amiibo_retail:${loaded.fingerprintSha256.slice(0, 12)}`,
        provider: 'amiibo_retail',
        label: this.label,
        complete: true,
        filenames,
        fingerprintSha256: loaded.fingerprintSha256,
        warnings: loaded.warnings || [],
        loadedAt: now,
        parts: {
          unfixedHex: fmtHexCompact(loaded.data.raw),
          lockedHex: fmtHexCompact(loaded.tag.raw),
          unfixedFile: parts.unfixedFile,
          lockedFile: parts.lockedFile,
        },
      };
    }

    return {
      id: 'amiibo_retail:pending',
      provider: 'amiibo_retail',
      label: this.label,
      complete: false,
      filenames,
      fingerprintSha256: sha256Hex(bytes),
      warnings: [
        parts.unfixedHex
          ? 'Loaded unfixed-info.bin (data key). Upload locked-secret.bin (80B) to complete keyset.'
          : 'Loaded locked-secret.bin (tag key). Upload unfixed-info.bin (80B) to complete keyset.',
      ],
      loadedAt: now,
      parts,
    };
  },

  canApply(tag) {
    return Boolean(tag && tag.proprietary_tag && tag.proprietary_tag.kind === 'gaming_amiibo');
  },

  applyToTag(tag, entry) {
    const base = {
      provider: this.id,
      provider_label: this.label,
      matched_key_id: entry?.id || '',
      key_fingerprint: entry?.fingerprintSha256 || '',
      key_filenames: entry?.filenames || [],
    };

    if (!entry || !entry.complete) {
      return {
        ...base,
        status: 'incomplete_key',
        verified: null,
        summary: entry?.warnings?.[0] || 'Incomplete Amiibo keyset (both unfixed-info.bin and locked-secret.bin are required).',
        details: [
          ['Decryption Status', 'Waiting for second 80B key half'],
          ['Loaded File(s)', (entry?.filenames || []).join(', ') || 'None'],
        ],
        parsed: null,
        plain_pages: [],
        plain_ntag_hex: '',
        error: null,
      };
    }

    if (tag.chip === 'NTAG I2C Plus 2K' || tag.proprietary_tag?.amiibo?.is_i2c_2k || tag.proprietary_tag?.amiibo?.format_version === 0x03) {
      return {
        ...base,
        status: 'unsupported_v3_2k',
        verified: null,
        summary: 'Amiibo v3 (Format 0x03 / NTAG I2C Plus 2K) uses an updated crypto scheme not supported by NTAG215 retail keys.',
        details: [
          ['Decryption Status', 'Unsupported (Amiibo v3 / NTAG I2C Plus 2K)'],
          ['Key Fingerprint', `${entry.fingerprintSha256.slice(0, 16)}…`],
        ],
        parsed: null,
        plain_pages: [],
        plain_ntag_hex: '',
        error: null,
      };
    }

    try {
      const combined = concatBytes(parseHex(entry.parts.unfixedHex), parseHex(entry.parts.lockedHex));
      const dec = decryptAmiibo(tag, combined);
      const p = dec.parsed;
      const usageLabel = USAGE_STATE_LABELS[p.usageState] || p.usageState;
      const status = dec.verified ? 'verified' : 'hmac_failed';

      const details = [
        ['HMAC Verification', dec.verified
          ? 'VERIFIED (Tag HMAC OK · Data HMAC OK)'
          : `FAILED (Tag HMAC ${dec.tagHmacValid ? 'OK' : 'FAIL'} · Data HMAC ${dec.dataHmacValid ? 'OK' : 'FAIL'})`],
        ['Usage State', usageLabel],
        ['Write Counter / Flags', `${p.writeCounter} · Flags=${p.flagsHex} (Owner=${p.isInitialized ? 'Yes' : 'No'}, AppData=${p.hasAppData ? 'Yes' : 'No'})`],
      ];

      if (p.isInitialized) {
        details.push(
          ['Nickname', p.nickname || '(blank)'],
          ['Owner Mii Name', p.miiName || '(blank)'],
          ['Setup / Last Write', `${p.setupDate || 'N/A'} / ${p.lastWriteDate || 'N/A'}`],
        );
      } else if (p.hasAppData && p.lastWriteDate) {
        details.push(['Last Write Date', p.lastWriteDate]);
      }

      if (p.hasAppData) {
        details.push(
          ['Game / App', `${p.appName} (0x${p.appIdHex})`],
          ['Title ID', p.titleIdHex || 'N/A'],
          ['App Save Data', `${p.appDataBytesUsed} / 216 non-zero bytes (App Write #${p.appWriteCounter})`],
        );
      }

      details.push(
        ['NTAG215 PWD / PACK', `Derived=${dec.password.pwdHex} · Stored=${dec.password.presentInDump ? `${dec.password.storedPwdHex} (${dec.password.matchesDerived ? 'Matches' : 'Custom'})` : 'Blank / Zeroed'}`],
        ['Keygen Salt (P24-31)', p.keygenSaltZeroed ? 'Zeroed (0x00)' : 'Populated (32B)'],
        ['Key Source', `${entry.filenames.join(' + ')} (SHA-256 ${entry.fingerprintSha256.slice(0, 12)}…)`],
      );

      let summary;
      if (!dec.verified) {
        summary = 'HMAC verification failed — dump may have a modified UID/BCC, corrupted bytes, or mismatched keyset.';
      } else if (p.isInitialized && p.hasAppData) {
        summary = `Verified · ${usageLabel} — ${p.appName}${p.nickname ? ` · "${p.nickname}"` : ''}${p.miiName ? ` (Mii: ${p.miiName})` : ''}`;
      } else if (p.hasAppData) {
        summary = `Verified · ${usageLabel} — ${p.appName}`;
      } else if (p.isInitialized) {
        summary = `Verified · ${usageLabel}${p.nickname ? ` — "${p.nickname}"` : ''}${p.miiName ? ` (Mii: ${p.miiName})` : ''}`;
      } else {
        summary = `Verified · ${usageLabel} (valid retail HMACs, no user save written)`;
      }

      const plainPages = dec.verified ? tagBytesToField532Pages(dec.plainNtag) : [];

      return {
        ...base,
        status,
        verified: dec.verified,
        tag_hmac_valid: dec.tagHmacValid,
        data_hmac_valid: dec.dataHmacValid,
        summary,
        details,
        parsed: {
          ...p,
          derived_pwd_hex: dec.password.pwdHex,
          stored_pwd_hex: dec.password.storedPwdHex,
          pwd_matches_derived: dec.password.matchesDerived,
        },
        plain_pages: plainPages,
        plain_ntag_hex: dec.verified ? fmtHex(dec.plainNtag) : '',
        error: null,
      };
    } catch (err) {
      return {
        ...base,
        status: 'error',
        verified: false,
        summary: `Decryption error: ${err.message}`,
        details: [
          ['Decryption Status', 'Error'],
          ['Reason', err.message],
        ],
        parsed: null,
        plain_pages: [],
        plain_ntag_hex: '',
        error: err.message,
      };
    }
  },
};

registerKeyProvider(AMIIBO_RETAIL_PROVIDER);

// =============================================================================
// KEY VAULT STORE (Browser localStorage Persistence + Automatic Tag Application)
// =============================================================================

function getDefaultStorage() {
  try {
    if (typeof globalThis !== 'undefined' && globalThis.localStorage) {
      return globalThis.localStorage;
    }
  } catch {}
  return null;
}

/**
 * Create a KeyVault instance backed by `localStorage` (or a custom Storage mock in tests).
 */
export function createKeyVault({ storage = getDefaultStorage(), storageKey = KEY_VAULT_STORAGE_KEY } = {}) {
  let entries = [];

  function save() {
    if (!storage) return;
    try {
      storage.setItem(storageKey, JSON.stringify({ version: 1, entries }));
    } catch {}
  }

  function load() {
    entries = [];
    if (!storage) return entries;
    try {
      const raw = storage.getItem(storageKey);
      if (!raw) return entries;
      const parsed = JSON.parse(raw);
      if (parsed && Array.isArray(parsed.entries)) {
        entries = parsed.entries.filter((e) => e && e.id && e.provider);
      }
    } catch {
      entries = [];
    }
    return entries;
  }

  function listEntries() {
    return entries.map((e) => ({
      id: e.id,
      provider: e.provider,
      label: e.label,
      complete: Boolean(e.complete),
      filenames: Array.isArray(e.filenames) ? e.filenames.slice() : [],
      fingerprintSha256: e.fingerprintSha256 || '',
      warnings: Array.isArray(e.warnings) ? e.warnings.slice() : [],
      loadedAt: e.loadedAt || '',
    }));
  }

  function importKeyFile(bytes, filename = '') {
    const raw = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const provider = _providers.find((p) => {
      try { return Boolean(p.canParse(raw, filename)); } catch { return false; }
    });
    if (!provider) {
      const hints = _providers.map((p) => p.acceptHint || p.label).join('; ');
      throw new Error(`Unrecognized key file "${filename || '(buffer)'}" (${raw.length}B). Supported: ${hints}`);
    }
    // Merge into an incomplete pending entry for this provider if one exists;
    // otherwise let the provider create a new entry (supporting multiple keysets per provider).
    const pending = typeof provider.findExisting === 'function'
      ? provider.findExisting(entries, raw, filename)
      : (entries.find((e) => e.provider === provider.id && !e.complete) || null);
    const updated = provider.importFile(raw, filename, pending);
    // Remove consumed pending entry when it promotes to a fingerprint-based complete ID
    if (pending && pending.id !== updated.id && !pending.complete) {
      entries = entries.filter((e) => e.id !== pending.id);
    }
    const idx = entries.findIndex((e) => e.id === updated.id);
    if (idx >= 0) entries[idx] = updated;
    else entries.push(updated);
    save();
    return updated;
  }

  function removeEntry(id) {
    const before = entries.length;
    entries = entries.filter((e) => e.id !== id);
    if (entries.length !== before) save();
    return entries.length !== before;
  }

  function clear() {
    entries = [];
    if (storage) {
      try { storage.removeItem(storageKey); } catch {}
    }
  }

  /**
   * Automatically apply matching key entries in the vault to `tag`.
   * Pre-filters by `provider.canApply(tag, entry)` so keys are never blindly applied
   * to unrelated tag families; when multiple keysets exist for the same provider,
   * tests complete entries first and returns the first cryptographically verified match.
   */
  function applyToTag(tag) {
    if (!tag) return null;
    const statusRank = { unsupported_v3_2k: 3, hmac_failed: 2, incomplete_key: 1, error: 0 };
    let fallback = null;
    let fallbackRank = -1;
    let totalAttempted = 0;

    for (const provider of _providers) {
      const candidates = entries
        .filter((e) => e.provider === provider.id)
        .filter((e) => typeof provider.canApply !== 'function' || provider.canApply(tag, e))
        .sort((a, b) => Number(Boolean(b.complete)) - Number(Boolean(a.complete)));
      if (!candidates.length) continue;

      let providerAttempted = 0;
      for (const entry of candidates) {
        const result = provider.applyToTag(tag, entry);
        if (!result) continue;
        if (entry.complete) {
          providerAttempted++;
          totalAttempted++;
        }
        const annotated = {
          ...result,
          matched_key_id: result.matched_key_id || entry.id,
          attempted_keys: providerAttempted || totalAttempted,
        };
        if (annotated.verified === true) {
          tag.decrypted_data = annotated;
          return annotated;
        }
        const rank = statusRank[annotated.status] ?? 0;
        if (rank > fallbackRank) {
          fallbackRank = rank;
          fallback = annotated;
        }
        // Unsupported chip/format applies to all keys of this provider; no need to retry remaining keys
        if (annotated.status === 'unsupported_v3_2k') break;
      }
    }

    if (fallback) {
      if (totalAttempted > 1 && fallback.status === 'hmac_failed') {
        fallback = {
          ...fallback,
          attempted_keys: totalAttempted,
          summary: `Tried ${totalAttempted} candidate keyset(s) — HMAC verification failed (wrong keyset or corrupted dump).`,
        };
      }
      tag.decrypted_data = fallback;
      return fallback;
    }
    tag.decrypted_data = null;
    return null;
  }

  load();

  return {
    load,
    save,
    listEntries,
    importKeyFile,
    removeEntry,
    clear,
    applyToTag,
  };
}
