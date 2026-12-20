// SPDX-License-Identifier: MIT

export const GUEST_PRE_IR_OP_PEEK = -1;
export const GUEST_PRE_IR_OP_RECORD = -2;
export const GUEST_PRE_IR_OP_BIND = -3;
export const GUEST_PRE_IR_RECORD_BYTES = 48;
export const GUEST_PRE_IR_BIND_BYTES = 16;
export const GUEST_PRE_IR_MAX_SPAN_LEN = 65536;
export const GUEST_PRE_IR_DEFAULT_MAX_ENTRIES = 4096;
const MAX_PENDING_TOKENS = 128;

export function formatGuestPreIrKey(keyHi, keyLo, guestRip) {
  return `${keyHi.toString(16)}:${keyLo.toString(16)}:${guestRip.toString(16)}`;
}

/**
 * Bounded LRU cache mapping (key_hi, key_lo, guest_rip) to verified guest-code
 * spans and their already-compiled WebAssembly.Module.
 */
export class GuestPreIrCache {
  #maxEntries;
  #index = new Map();
  #lru = new Set();
  #lastLru = null;
  #pendingTokens = new Map();
  #nextToken = 1n;

  constructor(maxEntries = GUEST_PRE_IR_DEFAULT_MAX_ENTRIES) {
    this.#maxEntries = maxEntries;
  }

  get size() {
    return this.#lru.size;
  }

  #lookup(keyHi, keyLo, guestRip) {
    const loMap = this.#index.get(keyHi);
    if (!loMap) return null;
    const ripMap = loMap.get(keyLo);
    if (!ripMap) return null;
    return ripMap.get(guestRip) ?? null;
  }

  #removeFromIndex(entry) {
    const loMap = this.#index.get(entry.keyHi);
    if (!loMap) return;
    const ripMap = loMap.get(entry.keyLo);
    if (!ripMap) return;
    ripMap.delete(entry.guestRip);
    if (ripMap.size === 0) {
      loMap.delete(entry.keyLo);
      if (loMap.size === 0) this.#index.delete(entry.keyHi);
    }
  }

  record(entry) {
    if (!entry || !(entry.module instanceof WebAssembly.Module)) return false;
    const spanLen = entry.spanLen >>> 0;
    if (spanLen < 1 || spanLen > GUEST_PRE_IR_MAX_SPAN_LEN) return false;
    const existing = this.#lookup(entry.keyHi, entry.keyLo, entry.guestRip);
    if (existing) {
      this.#lru.delete(existing);
    } else if (this.#lru.size >= this.#maxEntries) {
      const oldest = this.#lru.values().next().value;
      if (oldest !== undefined) {
        this.#lru.delete(oldest);
        this.#removeFromIndex(oldest);
        if (this.#lastLru === oldest) this.#lastLru = null;
      }
    }
    const stored = {
      keyHi: entry.keyHi,
      keyLo: entry.keyLo,
      guestRip: entry.guestRip,
      spanLen,
      flags: entry.flags >>> 0,
      codeHashHi: entry.codeHashHi,
      codeHashLo: entry.codeHashLo,
      module: entry.module,
      byteLength: entry.byteLength >>> 0,
      functionCount: entry.functionCount >>> 0,
    };
    let loMap = this.#index.get(stored.keyHi);
    if (!loMap) {
      loMap = new Map();
      this.#index.set(stored.keyHi, loMap);
    }
    let ripMap = loMap.get(stored.keyLo);
    if (!ripMap) {
      ripMap = new Map();
      loMap.set(stored.keyLo, ripMap);
    }
    ripMap.set(stored.guestRip, stored);
    this.#lru.add(stored);
    this.#lastLru = stored;
    return true;
  }

  peek(keyHi, keyLo, guestRip) {
    const entry = this.#lookup(keyHi, keyLo, guestRip);
    if (!entry) return null;
    // Refresh LRU order only when not already at the MRU tail.
    if (this.#lastLru !== entry) {
      this.#lru.delete(entry);
      this.#lru.add(entry);
      this.#lastLru = entry;
    }
    const token = this.#nextToken++;
    if (this.#pendingTokens.size >= MAX_PENDING_TOKENS) {
      const oldest = this.#pendingTokens.keys().next().value;
      if (oldest !== undefined) this.#pendingTokens.delete(oldest);
    }
    this.#pendingTokens.set(token, entry);
    return {
      token,
      spanLen: entry.spanLen,
      flags: entry.flags,
      codeHashHi: entry.codeHashHi,
      codeHashLo: entry.codeHashLo,
    };
  }

  takeToken(token, expectedCodeHashLo = 0n) {
    const entry = this.#pendingTokens.get(token);
    if (!entry) return null;
    this.#pendingTokens.delete(token);
    if (expectedCodeHashLo !== 0n && entry.codeHashLo !== expectedCodeHashLo) {
      return null;
    }
    return entry;
  }

  hydrateEntries(entries) {
    if (!Array.isArray(entries)) return 0;
    let added = 0;
    for (const entry of entries) {
      if (this.record(entry)) added++;
    }
    return added;
  }

  exportEntries() {
    return Array.from(this.#lru);
  }

  clear() {
    this.#index.clear();
    this.#lru.clear();
    this.#lastLru = null;
    this.#pendingTokens.clear();
  }
}
