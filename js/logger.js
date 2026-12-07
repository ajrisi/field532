// Structured Human-Readable Interaction & Raw Byte Logger

import { fmtHex } from './constants.js';

export class InteractionLog {
  constructor(maxEntries = 2000) {
    this.maxEntries = maxEntries;
    this.entries = [];
    this._nextId = 1;
    this._listeners = new Set();
  }

  add(summary, { level = 'info', category = 'system', tx = null, rx = null, ms = null, details = null } = {}) {
    const now = new Date();
    const ts = now.toTimeString().slice(0, 8) + '.' + String(now.getMilliseconds()).padStart(3, '0');
    const entry = {
      id: this._nextId++,
      ts,
      level,
      category,
      summary,
      txHex: tx ? fmtHex(tx) : '',
      rxHex: rx ? fmtHex(rx) : '',
      txLen: tx ? tx.length : 0,
      rxLen: rx ? rx.length : 0,
      ms: ms !== null ? Math.round(ms) : null,
      details: details || {},
    };
    this.entries.unshift(entry);
    if (this.entries.length > this.maxEntries) {
      this.entries.length = this.maxEntries;
    }
    for (const fn of this._listeners) {
      try { fn(entry); } catch {}
    }
    return entry;
  }

  clear() {
    this.entries.length = 0;
    for (const fn of this._listeners) {
      try { fn(null); } catch {}
    }
  }

  subscribe(fn) {
    this._listeners.add(fn);
    return () => this._listeners.delete(fn);
  }
}
